package collector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"

	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

// fakeCW answers GetMetricData from a table of id -> values (newest first), in pages of pageSize
// results, and records every call.
type fakeCW struct {
	values   map[string][]float64
	pageSize int
	failFrom int // fail every call from this index on (0 = never)
	calls    []*cloudwatch.GetMetricDataInput
}

func (f *fakeCW) GetMetricData(_ context.Context, in *cloudwatch.GetMetricDataInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricDataOutput, error) {
	cp := *in // the collector reuses its input across pages: record what this call saw
	f.calls = append(f.calls, &cp)
	if f.failFrom > 0 && len(f.calls) >= f.failFrom {
		return nil, errors.New("ThrottlingException")
	}
	var all []types.MetricDataResult
	for _, q := range in.MetricDataQueries {
		id := aws.ToString(q.Id)
		vals := f.values[id]
		ts := make([]time.Time, len(vals))
		for i := range vals {
			ts[i] = time.Date(2026, 12, 1, 10, 9-i, 0, 0, time.UTC)
		}
		all = append(all, types.MetricDataResult{Id: aws.String(id), Values: vals, Timestamps: ts})
	}
	start := 0
	if in.NextToken != nil {
		fmt.Sscan(*in.NextToken, &start)
	}
	end := len(all)
	out := &cloudwatch.GetMetricDataOutput{}
	if f.pageSize > 0 && start+f.pageSize < len(all) {
		end = start + f.pageSize
		out.NextToken = aws.String(fmt.Sprint(end))
	}
	out.MetricDataResults = all[start:end]
	return out, nil
}

func cwRule(name string) config.Rule {
	return config.Rule{Name: name, Type: models.SourceCloudWatch, Namespace: "AWS/ECS", Metric: "CPUUtilization",
		Statistic: "Average", Dimensions: map[string]string{"ServiceName": name}}
}

var now = time.Date(2026, 12, 1, 10, 10, 30, 0, time.UTC)

func byRule(s []models.Sample) map[string]models.Sample {
	m := map[string]models.Sample{}
	for _, x := range s {
		m[x.Rule] = x
	}
	return m
}

func TestOneCallForAllRulesWithTheLatestValue(t *testing.T) {
	f := &fakeCW{values: map[string][]float64{"r0": {91, 40, 30}, "r1": {12}}}
	c := &CloudWatch{API: f, Rules: []config.Rule{cwRule("api"), cwRule("web"), {Name: "probe", Type: models.SourceHealthCheck}},
		Lookback: 10 * time.Minute, Period: time.Minute}
	got, err := c.Collect(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || len(f.calls[0].MetricDataQueries) != 2 {
		t.Fatalf("want one call with 2 queries (healthcheck rules skipped), got %d calls", len(f.calls))
	}
	s := byRule(got)
	if s["api"].Value != 91 || s["api"].Subject != "api" || s["web"].Value != 12 {
		t.Fatalf("want the newest value per rule, got %+v", got)
	}
	in := f.calls[0]
	q := in.MetricDataQueries[0].MetricStat
	if aws.ToInt32(q.Period) != 60 || aws.ToString(q.Stat) != "Average" || in.ScanBy != types.ScanByTimestampDescending {
		t.Fatalf("query: %+v", q)
	}
	if !in.EndTime.Equal(time.Date(2026, 12, 1, 10, 10, 0, 0, time.UTC)) || !in.StartTime.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("window should be aligned to the period: %v .. %v", in.StartTime, in.EndTime)
	}
}

func TestNoDatapointIsAMissingSample(t *testing.T) {
	c := &CloudWatch{API: &fakeCW{values: map[string][]float64{}}, Rules: []config.Rule{cwRule("api")}, Lookback: 10 * time.Minute, Period: time.Minute}
	got, err := c.Collect(context.Background(), now)
	if err != nil || len(got) != 1 || !got[0].Missing {
		t.Fatalf("want one missing sample, got %+v %v", got, err)
	}
}

func TestBatchesOf500AndPagination(t *testing.T) {
	var rules []config.Rule
	values := map[string][]float64{}
	for i := range 501 {
		rules = append(rules, cwRule(fmt.Sprintf("svc%d", i)))
		values[fmt.Sprintf("r%d", i)] = []float64{float64(i)}
	}
	f := &fakeCW{values: values, pageSize: 100}
	c := &CloudWatch{API: f, Rules: rules, Lookback: 10 * time.Minute, Period: time.Minute}
	got, err := c.Collect(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	sizes := []int{}
	for _, call := range f.calls {
		if call.NextToken == nil {
			sizes = append(sizes, len(call.MetricDataQueries))
		}
	}
	if !slices.Equal(sizes, []int{500, 1}) {
		t.Fatalf("want batches of 500 and 1, got %v", sizes)
	}
	s := byRule(got)
	if len(got) != 501 || s["svc500"].Value != 500 || s["svc250"].Value != 250 || s["svc250"].Missing {
		t.Fatalf("pages not merged: %d samples", len(got))
	}
}

func TestAFailedBatchYieldsNoSamplesNotZeroes(t *testing.T) {
	var rules []config.Rule
	for i := range 501 {
		rules = append(rules, cwRule(fmt.Sprintf("svc%d", i)))
	}
	f := &fakeCW{values: map[string][]float64{"r500": {7}}, failFrom: 2}
	c := &CloudWatch{API: f, Rules: rules, Lookback: 10 * time.Minute, Period: time.Minute}
	got, err := c.Collect(context.Background(), now)
	if err == nil || !strings.Contains(err.Error(), "ThrottlingException") {
		t.Fatalf("want the batch error, got %v", err)
	}
	if len(got) != 500 {
		t.Fatalf("the failed batch must give no samples (unknown, not missing): got %d", len(got))
	}
}
