# HumanPass for Go

Official Go server SDK for [Valgix HumanPass](https://docs.valgix.com/humanpass/).

```bash
go get github.com/valgixcenter/humanpass-go
```

```go
client, err := humanpass.New(os.Getenv("HUMANPASS_SECRET_KEY"), nil)
if err != nil {
    log.Fatal(err)
}

result, err := client.Verify(ctx, humanpass.VerifyInput{
    Response: response,
    ExpectedAction: "signup",
    ExpectedHostname: "example.com",
})
if err != nil || !result.Success {
    // Reject the protected operation.
}
```

Keep the secret key on your server. Browser applications use the HumanPass widget and a public site key instead.
