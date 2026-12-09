package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/selectelv2"
)

const (
	providerType = "selectelv2-dns"
	accessType   = "selectelv2-dns"
)

type accessConfig struct {
	Username  setting `json:"username"`
	Password  setting `json:"password"`
	AccountId setting `json:"accountId"`
	ProjectId setting `json:"projectId"`
}

func (c accessConfig) validate() error {
	if c.Username == "" {
		return fmt.Errorf("DNS access config requires %s", "username")
	}
	if c.Password == "" {
		return fmt.Errorf("DNS access config requires %s", "password")
	}
	if c.AccountId == "" {
		return fmt.Errorf("DNS access config requires %s", "accountId")
	}
	if c.ProjectId == "" {
		return fmt.Errorf("DNS access config requires %s", "projectId")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	BaseUrl        setting `json:"baseUrl"`
	AuthRegion     setting `json:"authRegion"`
	AuthUrl        setting `json:"authUrl"`
	UserDomainName setting `json:"userDomainName"`
	HttpTimeout    setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"SELECTELV2_USERNAME":         string(access.Username),
		"SELECTELV2_PASSWORD":         string(access.Password),
		"SELECTELV2_ACCOUNT_ID":       string(access.AccountId),
		"SELECTELV2_PROJECT_ID":       string(access.ProjectId),
		"SELECTELV2_BASE_URL":         string(opts.BaseUrl),
		"SELECTELV2_AUTH_REGION":      string(opts.AuthRegion),
		"SELECTELV2_AUTH_URL":         string(opts.AuthUrl),
		"SELECTELV2_USER_DOMAIN_NAME": string(opts.UserDomainName),
		"SELECTELV2_HTTP_TIMEOUT":     string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["SELECTELV2_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
