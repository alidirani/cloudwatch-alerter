// Package collector turns AWS metrics and HTTP probes into samples, one per rule and subject.
package collector

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"

	"github.com/alidirani/cloudwatch-alerter/internal/config"
	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

// maxQueries is GetMetricData's limit of metric queries per call.
const maxQueries = 500

// MetricDataAPI is the one CloudWatch call the collector makes.
type MetricDataAPI interface {
	GetMetricData(ctx context.Context, in *cloudwatch.GetMetricDataInput, opts ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricDataOutput, error)
}

// CloudWatch fetches every CloudWatch rule's metric in as few GetMetricData calls as possible:
// one per 500 rules per cycle, instead of one GetMetricStatistics call per rule. The SDK's own
// retryer handles throttling.
type CloudWatch struct {
	API      MetricDataAPI
	Rules    []config.Rule
	Lookback time.Duration
	Period   time.Duration
}

// Collect returns one sample per CloudWatch rule. A rule whose metric had no datapoint in the
// lookback window gets a Missing sample. A rule in a batch whose call failed gets no sample at
// all: the manager then leaves its state as it is, rather than resolving it on an API error.
func (c *CloudWatch) Collect(ctx context.Context, now time.Time) ([]models.Sample, error) {
	var rules []config.Rule
	for _, r := range c.Rules {
		if r.Type == models.SourceCloudWatch {
			rules = append(rules, r)
		}
	}
	var samples []models.Sample
	var errs []error
	for start := 0; start < len(rules); start += maxQueries {
		end := min(start+maxQueries, len(rules))
		got, err := c.batch(ctx, now, rules[start:end], start)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		samples = append(samples, got...)
	}
	return samples, errors.Join(errs...)
}

func (c *CloudWatch) batch(ctx context.Context, now time.Time, rules []config.Rule, offset int) ([]models.Sample, error) {
	queries := make([]types.MetricDataQuery, 0, len(rules))
	byID := make(map[string]config.Rule, len(rules))
	for i, r := range rules {
		id := "r" + strconv.Itoa(offset+i) // ids must start with a lower-case letter
		byID[id] = r
		queries = append(queries, types.MetricDataQuery{
			Id: aws.String(id),
			MetricStat: &types.MetricStat{
				Metric: &types.Metric{
					Namespace:  aws.String(r.Namespace),
					MetricName: aws.String(r.Metric),
					Dimensions: dimensions(r.Dimensions),
				},
				Period: aws.Int32(int32(c.Period / time.Second)),
				Stat:   aws.String(r.Statistic),
			},
			ReturnData: aws.Bool(true),
		})
	}

	latest := map[string]float64{}
	at := map[string]time.Time{}
	in := &cloudwatch.GetMetricDataInput{
		MetricDataQueries: queries,
		StartTime:         aws.Time(now.Add(-c.Lookback).Truncate(c.Period)),
		EndTime:           aws.Time(now.Truncate(c.Period)),
		ScanBy:            types.ScanByTimestampDescending,
	}
	for {
		out, err := c.API.GetMetricData(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("GetMetricData (%d rules): %w", len(rules), err)
		}
		for _, res := range out.MetricDataResults {
			id := aws.ToString(res.Id)
			if _, seen := latest[id]; seen || len(res.Values) == 0 || len(res.Timestamps) == 0 {
				continue // newest first: the first value seen for an id is the one to keep
			}
			latest[id] = res.Values[0]
			at[id] = res.Timestamps[0]
		}
		if out.NextToken == nil {
			break
		}
		in.NextToken = out.NextToken
	}

	samples := make([]models.Sample, 0, len(rules))
	for id, r := range byID {
		s := models.Sample{Rule: r.Name, Subject: r.RuleSubject(), At: now}
		if v, ok := latest[id]; ok {
			s.Value, s.At = v, at[id]
		} else {
			s.Missing = true
		}
		samples = append(samples, s)
	}
	return samples, nil
}

func dimensions(m map[string]string) []types.Dimension {
	out := make([]types.Dimension, 0, len(m))
	for k, v := range m {
		out = append(out, types.Dimension{Name: aws.String(k), Value: aws.String(v)})
	}
	return out
}
