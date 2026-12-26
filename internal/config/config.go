package config

import (
	"context"
	"os"
	"strings"

	"github.com/pkg/errors"

	"github.com/Kaese72/cloud-user-registry/internal/logging"
	"github.com/spf13/viper"
)

type DatabaseConfig struct {
	Host     string `json:"host" mapstructure:"host"`
	Port     int    `json:"port" mapstructure:"port"`
	User     string `json:"user" mapstructure:"user"`
	Password string `json:"password" mapstructure:"password"`
	Database string `json:"database" mapstructure:"database"`
}

func (conf DatabaseConfig) Validate() error {
	if conf.Host == "" {
		return errors.New("must supply database host")
	}
	return nil
}

type AuthConfig struct {
	RSAPrivateKeyPath      string `json:"rsa-private-key-path" mapstructure:"rsa-private-key-path"`
	RefreshSecret          string `json:"refresh-secret" mapstructure:"refresh-secret"`
	UseTokenExpiryMinutes  int    `json:"use-token-expiry-minutes" mapstructure:"use-token-expiry-minutes"`
	RefreshTokenExpiryDays int    `json:"refresh-token-expiry-days" mapstructure:"refresh-token-expiry-days"`
}

func (conf AuthConfig) Validate() error {
	if conf.RSAPrivateKeyPath == "" {
		return errors.New("must supply auth rsa-private-key-path")
	}
	if conf.RefreshSecret == "" {
		return errors.New("must supply auth refresh-secret")
	}
	return nil
}

type SMTPConfig struct {
	Host     string `json:"host" mapstructure:"host"`
	Port     int    `json:"port" mapstructure:"port"`
	Username string `json:"username" mapstructure:"username"`
	Password string `json:"password" mapstructure:"password"`
	From     string `json:"from" mapstructure:"from"`
}

func (conf SMTPConfig) Validate() error {
	if conf.Host == "" {
		return errors.New("must supply smtp host")
	}
	if conf.From == "" {
		return errors.New("must supply smtp from address")
	}
	return nil
}

// PasswordResetConfig configures the "forgot password" email flow.
type PasswordResetConfig struct {
	// TokenExpiryMinutes is how long a reset link stays valid after being
	// emailed.
	TokenExpiryMinutes int `json:"token-expiry-minutes" mapstructure:"token-expiry-minutes"`
	// URLBase is the cloud-ui page the reset link points to; the reset
	// token is appended as a "?token=" query parameter.
	URLBase string `json:"url-base" mapstructure:"url-base"`
}

func (conf PasswordResetConfig) Validate() error {
	if conf.URLBase == "" {
		return errors.New("must supply password-reset url-base")
	}
	return nil
}

// InternalConfig configures the internal listener used only by other cloud
// services, each authenticated as its own Kubernetes ServiceAccount via the
// TokenReview API (huemie-lib/k8sauth).
type InternalConfig struct {
	// TokenAudience is the audience a caller's ServiceAccount token must have
	// been issued for. Must match the `audience` on the callers' projected
	// ServiceAccount token volumes.
	TokenAudience string `json:"token-audience" mapstructure:"token-audience"`
}

func (conf InternalConfig) Validate() error {
	if conf.TokenAudience == "" {
		return errors.New("must supply internal token-audience")
	}
	return nil
}

// KubernetesConfig configures this process's own Kubernetes clientset, used
// to verify the ServiceAccount tokens presented to the internal listener.
type KubernetesConfig struct {
	// ApiserverProxyURL, if set, routes TokenReview calls through an HTTP
	// CONNECT proxy dedicated to reaching the apiserver -- see
	// huemie-lib/k8sauth.NewInClusterClientset for why this is its own
	// setting rather than a generic HTTPS_PROXY env var.
	ApiserverProxyURL string `json:"apiserver-proxy-url" mapstructure:"apiserver-proxy-url"`
}

// DebugConfig holds settings that exist only to make local development
// possible and must never be set in a real deployment.
type DebugConfig struct {
	// Namespace overrides huemie-lib/k8sauth.CurrentNamespace() for the
	// internal listener's ServiceAccount check. Only needed when running
	// outside a pod. Left empty, the real namespace is read as normal.
	Namespace string `json:"namespace" mapstructure:"namespace"`
}

type Config struct {
	Database      DatabaseConfig      `json:"database" mapstructure:"database"`
	Auth          AuthConfig          `json:"auth" mapstructure:"auth"`
	SMTP          SMTPConfig          `json:"smtp" mapstructure:"smtp"`
	PasswordReset PasswordResetConfig `json:"password-reset" mapstructure:"password-reset"`
	Port          int                 `json:"port" mapstructure:"port"`
	// InternalPort serves the endpoints meant only for other cloud services
	// (see internalwebapp). It is deliberately a separate listener from Port:
	// the public ingress routes to Port and never to this one, so these
	// endpoints are not reachable from the internet at all, and the
	// ServiceAccount check is defence in depth rather than the only barrier.
	InternalPort int              `json:"internal-port" mapstructure:"internal-port"`
	Internal     InternalConfig   `json:"internal" mapstructure:"internal"`
	Kubernetes   KubernetesConfig `json:"kubernetes" mapstructure:"kubernetes"`
	Debug        DebugConfig      `json:"debug" mapstructure:"debug"`
}

func (conf Config) Validate() error {
	if err := conf.Database.Validate(); err != nil {
		return err
	}
	if err := conf.Auth.Validate(); err != nil {
		return err
	}
	if err := conf.SMTP.Validate(); err != nil {
		return err
	}
	if err := conf.PasswordReset.Validate(); err != nil {
		return err
	}
	if err := conf.Internal.Validate(); err != nil {
		return err
	}
	return nil
}

var Loaded Config

func init() {
	// We have elected to not use AutomaticEnv() because of https://github.com/spf13/viper/issues/584
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))

	viper.BindEnv("database.host")
	viper.BindEnv("database.port")
	viper.BindEnv("database.user")
	viper.BindEnv("database.password")
	viper.BindEnv("database.database")
	viper.SetDefault("database.port", 3306)
	viper.SetDefault("database.database", "clouduserregistry")

	viper.BindEnv("auth.rsa-private-key-path")
	viper.BindEnv("auth.refresh-secret")
	viper.BindEnv("auth.use-token-expiry-minutes")
	viper.SetDefault("auth.use-token-expiry-minutes", 10)
	viper.BindEnv("auth.refresh-token-expiry-days")
	viper.SetDefault("auth.refresh-token-expiry-days", 7)

	viper.BindEnv("smtp.host")
	viper.BindEnv("smtp.port")
	viper.SetDefault("smtp.port", 587)
	viper.BindEnv("smtp.username")
	viper.BindEnv("smtp.password")
	viper.BindEnv("smtp.from")

	viper.BindEnv("password-reset.token-expiry-minutes")
	viper.SetDefault("password-reset.token-expiry-minutes", 30)
	viper.BindEnv("password-reset.url-base")

	viper.BindEnv("logging.stdout")
	viper.SetDefault("logging.stdout", true)
	viper.BindEnv("logging.http.url")

	viper.BindEnv("port")
	viper.SetDefault("port", 8080)
	viper.BindEnv("internal-port")
	viper.SetDefault("internal-port", 8081)

	viper.BindEnv("internal.token-audience")
	viper.SetDefault("internal.token-audience", "humi-cloud-user-registry-internal")

	viper.BindEnv("kubernetes.apiserver-proxy-url")

	// Local-development-only override. Never set this in a real deployment --
	// see DebugConfig.
	viper.BindEnv("debug.namespace")

	err := viper.Unmarshal(&Loaded)
	if err != nil {
		logging.Error(err.Error(), context.TODO())
		os.Exit(1)
	}
}
