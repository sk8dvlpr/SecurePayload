module github.com/sk8dvlpr/securepayload/envoy-authz

go 1.26.12

require github.com/sk8dvlpr/securepayload-go v0.0.0

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/sk8dvlpr/securepayload-go => ../go-sdk
