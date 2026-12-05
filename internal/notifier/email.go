package notifier

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"

	"github.com/alidirani/cloudwatch-alerter/internal/models"
)

// SendEmailAPI is the one SES call the notifier makes.
type SendEmailAPI interface {
	SendEmail(ctx context.Context, in *sesv2.SendEmailInput, opts ...func(*sesv2.Options)) (*sesv2.SendEmailOutput, error)
}

// Email sends urgent notifications, and their resolutions, through SES. Warnings stay in Slack:
// email is for what should wake someone up.
type Email struct {
	API  SendEmailAPI
	From string
	To   []string
}

// Name is "email".
func (e *Email) Name() string { return "email" }

var emailTmpl = template.Must(template.New("email").Funcs(template.FuncMap{
	"value": func(a models.Alert) string { return FormatValue(a.Value, a.Unit, a.NoData) },
	"cond":  func(a models.Alert) string { return FormatCondition(a.Operator, a.Threshold, a.Unit) },
}).Parse(`<!DOCTYPE html>
<html><body style="font-family:sans-serif">
<h2 style="color:{{if .Resolved}}#2EB67D{{else}}#E01E5A{{end}}">{{.Heading}}</h2>
{{range .Alerts}}<p><b>{{.Title}}</b> on <code>{{.Subject}}</code><br>
{{if $.Resolved}}Resolved.{{else}}Value {{value .}} (alert when {{cond .}}), firing since {{.FiredAt.UTC.Format "2006-01-02 15:04 UTC"}}.{{end}}
{{if .Description}}<br>{{.Description}}{{end}}
{{if .Runbook}}<br><a href="{{.Runbook}}">Runbook</a>{{end}}</p>
{{end}}</body></html>`))

// Notify sends one email for an urgent notification; anything else is skipped.
func (e *Email) Notify(ctx context.Context, n Notification) error {
	if n.Severity() != models.SeverityUrgent {
		return nil
	}
	subject, html, text, err := e.Render(n)
	if err != nil {
		return err
	}
	_, err = e.API.SendEmail(ctx, &sesv2.SendEmailInput{
		FromEmailAddress: aws.String(e.From),
		Destination:      &types.Destination{ToAddresses: e.To},
		Content: &types.EmailContent{Simple: &types.Message{
			Subject: &types.Content{Data: aws.String(subject), Charset: aws.String("UTF-8")},
			Body: &types.Body{
				Html: &types.Content{Data: aws.String(html), Charset: aws.String("UTF-8")},
				Text: &types.Content{Data: aws.String(text), Charset: aws.String("UTF-8")},
			},
		}},
	})
	if err != nil {
		return fmt.Errorf("ses: %w", err)
	}
	return nil
}

// Render returns the subject, the HTML body (escaped by html/template) and a plain-text body.
func (e *Email) Render(n Notification) (subject, html, text string, err error) {
	prefix := "[URGENT] "
	if n.Kind == Resolved {
		prefix = "[RESOLVED] "
	}
	subject = prefix + plainHeadline(n)
	var buf bytes.Buffer
	err = emailTmpl.Execute(&buf, struct {
		Heading  string
		Resolved bool
		Alerts   []models.Alert
	}{subject, n.Kind == Resolved, n.Alerts})
	if err != nil {
		return "", "", "", err
	}
	var t strings.Builder
	t.WriteString(subject + "\n\n")
	for _, a := range n.Alerts {
		fmt.Fprintf(&t, "%s on %s: %s (alert when %s)\n", a.Title, a.Subject,
			FormatValue(a.Value, a.Unit, a.NoData), FormatCondition(a.Operator, a.Threshold, a.Unit))
		if a.Runbook != "" {
			t.WriteString("Runbook: " + a.Runbook + "\n")
		}
	}
	return subject, buf.String(), t.String(), nil
}

func plainHeadline(n Notification) string {
	if len(n.Alerts) == 1 {
		return n.Alerts[0].Title + " on " + n.Alerts[0].Subject
	}
	return fmt.Sprintf("%d alerts", len(n.Alerts))
}
