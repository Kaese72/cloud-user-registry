package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Kaese72/cloud-user-registry/cloudtoken"
	"github.com/Kaese72/cloud-user-registry/internal/adminwebapp"
	"github.com/Kaese72/cloud-user-registry/internal/authwebapp"
	"github.com/Kaese72/cloud-user-registry/internal/config"
	"github.com/Kaese72/cloud-user-registry/internal/groupwebapp"
	"github.com/Kaese72/cloud-user-registry/internal/internalwebapp"
	"github.com/Kaese72/cloud-user-registry/internal/logging"
	"github.com/Kaese72/cloud-user-registry/internal/mailer"
	"github.com/Kaese72/cloud-user-registry/internal/passwordresetwebapp"
	"github.com/Kaese72/cloud-user-registry/internal/persistence/mariadb"
	"github.com/Kaese72/cloud-user-registry/internal/tokens"
	"github.com/Kaese72/cloud-user-registry/internal/userwebapp"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humamux"
	"github.com/gorilla/mux"

	"github.com/Kaese72/huemie-lib/k8sauth"
	"github.com/Kaese72/huemie-lib/telemetry"
	_ "github.com/go-sql-driver/mysql"
)

// internalTrustedServiceAccountNames are the only Kubernetes ServiceAccounts
// allowed to call the internal listener -- see k8sauth.RequireServiceAccount.
// Hardcoded, not configuration: who may look up users is a security boundary
// of this service, not a per-deployment knob. Each caller needs its own
// ServiceAccount: never add "default", which every pod without one runs as.
var internalTrustedServiceAccountNames = []string{"appliance-registry", "subscription-service"}

func main() {
	shutdownTelemetry := telemetry.Setup(context.Background(), "cloud-user-registry")
	defer shutdownTelemetry(context.Background())

	if err := config.Loaded.Validate(); err != nil {
		logging.Error(err.Error(), context.TODO())
		os.Exit(1)
	}

	dbPersistence, err := mariadb.NewMariadbPersistence(config.Loaded.Database)
	if err != nil {
		logging.Error(err.Error(), context.Background())
		os.Exit(1)
	}

	keyBytes, err := os.ReadFile(config.Loaded.Auth.RSAPrivateKeyPath)
	if err != nil {
		logging.Error("failed to read RSA private key: "+err.Error(), context.Background())
		os.Exit(1)
	}
	privateKey, err := tokens.ParseRSAPrivateKey(keyBytes)
	if err != nil {
		logging.Error("failed to parse RSA private key: "+err.Error(), context.Background())
		os.Exit(1)
	}

	useTokenExpiry := time.Duration(config.Loaded.Auth.UseTokenExpiryMinutes) * time.Minute
	refreshTokenExpiry := time.Duration(config.Loaded.Auth.RefreshTokenExpiryDays) * 24 * time.Hour

	authApp := authwebapp.NewWebApp(dbPersistence, privateKey, config.Loaded.Auth.RefreshSecret, useTokenExpiry, refreshTokenExpiry)
	userApp := userwebapp.NewWebApp(dbPersistence, &privateKey.PublicKey)
	groupApp := groupwebapp.NewWebApp(dbPersistence, &privateKey.PublicKey)
	passwordResetApp := passwordresetwebapp.NewWebApp(dbPersistence, mailer.New(config.Loaded.SMTP), config.Loaded.PasswordReset)
	adminApp := adminwebapp.NewWebApp(dbPersistence, &privateKey.PublicKey)
	internalApp := internalwebapp.NewWebApp(dbPersistence)

	router := mux.NewRouter()
	router.Use(cloudtoken.Middleware(
		&privateKey.PublicKey,
		"/service/cloud-user-registry/v0/registration",
		"/service/cloud-user-registry/v0/authentication/login",
		"/service/cloud-user-registry/v0/authentication/logout",
		"/service/cloud-user-registry/v0/authentication/password-reset",
		"/service/cloud-user-registry/docs",
		"/service/cloud-user-registry/openapi",
	))
	humaConfig := huma.DefaultConfig("cloud-user-registry", "1.0.0")
	humaConfig.OpenAPIPath = "/service/cloud-user-registry/openapi"
	humaConfig.DocsPath = "/service/cloud-user-registry/docs"
	api := humamux.New(router, humaConfig)

	huma.Post(api, "/service/cloud-user-registry/v0/registration", authApp.Register)
	huma.Post(api, "/service/cloud-user-registry/v0/authentication/login", authApp.Login)
	huma.Post(api, "/service/cloud-user-registry/v0/authentication/logout", authApp.Logout)
	huma.Post(api, "/service/cloud-user-registry/v0/groups/{groupId:[0-9]+}/select", authApp.SelectGroup)

	huma.Post(api, "/service/cloud-user-registry/v0/authentication/password-reset", passwordResetApp.RequestReset)
	huma.Post(api, "/service/cloud-user-registry/v0/authentication/password-reset/confirm", passwordResetApp.ConfirmReset)

	huma.Get(api, "/service/cloud-user-registry/v0/users/me", userApp.GetMe)
	huma.Put(api, "/service/cloud-user-registry/v0/users/me", userApp.UpdateMe)
	huma.Put(api, "/service/cloud-user-registry/v0/users/me/password", userApp.UpdateMyPassword)

	huma.Get(api, "/service/cloud-user-registry/v0/groups", groupApp.ListMyGroups)
	huma.Get(api, "/service/cloud-user-registry/v0/groups/current", groupApp.GetCurrentGroup)
	huma.Patch(api, "/service/cloud-user-registry/v0/groups/current", groupApp.UpdateCurrentGroup)
	huma.Get(api, "/service/cloud-user-registry/v0/groups/current/members", groupApp.ListCurrentGroupMembers)
	huma.Put(api, "/service/cloud-user-registry/v0/groups/current/members/{userId:[0-9]+}/admin", groupApp.SetMemberAdmin)
	huma.Delete(api, "/service/cloud-user-registry/v0/groups/current/members/{userId:[0-9]+}", groupApp.RemoveMember)

	huma.Post(api, "/service/cloud-user-registry/v0/groups/current/invitations", groupApp.CreateInvitation)
	huma.Get(api, "/service/cloud-user-registry/v0/invitations", groupApp.ListMyInvitations)
	huma.Post(api, "/service/cloud-user-registry/v0/invitations/{invitationId:[0-9]+}/accept", groupApp.AcceptInvitation)
	huma.Post(api, "/service/cloud-user-registry/v0/invitations/{invitationId:[0-9]+}/decline", groupApp.DeclineInvitation)

	// Platform admin endpoints - see the README's "Platform admins".
	huma.Get(api, "/service/cloud-user-registry/v0/admin/users", adminApp.ListUsers)
	huma.Delete(api, "/service/cloud-user-registry/v0/admin/users/{userId:[0-9]+}", adminApp.DeleteUser)

	clientset, err := k8sauth.NewInClusterClientset(config.Loaded.Kubernetes.ApiserverProxyURL)
	if err != nil {
		logging.Error("failed to build in-cluster Kubernetes clientset: "+err.Error(), context.Background())
		os.Exit(1)
	}
	namespace := config.Loaded.Debug.Namespace
	if namespace == "" {
		namespace, err = k8sauth.CurrentNamespace()
		if err != nil {
			logging.Error("failed to determine this pod's own namespace: "+err.Error(), context.Background())
			os.Exit(1)
		}
	}

	// Internal-only API for other cloud services, on its own port so the
	// public ingress can never route to it. The handlers don't authenticate
	// the caller themselves; this middleware does it for every route.
	internalRouter := mux.NewRouter()
	internalRouter.Use(k8sauth.RequireServiceAccount(clientset, internalTrustedServiceAccountNames, config.Loaded.Internal.TokenAudience, namespace))
	internalHumaConfig := huma.DefaultConfig("cloud-user-registry-internal", "1.0.0")
	internalHumaConfig.OpenAPIPath = "/service/cloud-user-registry-internal/openapi"
	internalHumaConfig.DocsPath = ""
	internalAPI := humamux.New(internalRouter, internalHumaConfig)
	huma.Get(internalAPI, "/service/cloud-user-registry-internal/v0/groups/{groupId:[0-9]+}/members/{userId:[0-9]+}", internalApp.GetGroupMember)
	huma.Get(internalAPI, "/service/cloud-user-registry-internal/v0/users/{userId:[0-9]+}/platform-admin", internalApp.GetPlatformAdmin)
	go func() {
		if err := http.ListenAndServe(fmt.Sprintf(":%d", config.Loaded.InternalPort), telemetry.Router(internalRouter)); err != nil {
			logging.Error(err.Error(), context.TODO())
			os.Exit(1)
		}
	}()

	if err := http.ListenAndServe(fmt.Sprintf(":%d", config.Loaded.Port), telemetry.Router(router)); err != nil {
		logging.Error(err.Error(), context.TODO())
	}
}
