# Sendified for Go

Requires Go 1.24 or later. The SDK uses only the standard library.

```sh
go get sendified.com/go
```

Import `sendified.com/go` and call `sendified.New(apiKey)` to send emails and push notifications or look up messages. Use `sendified.VerifyWebhook` to verify webhook signatures against the original request body.

[Sendified documentation](https://www.sendified.com/docs)
