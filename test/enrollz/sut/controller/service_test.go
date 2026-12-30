//
// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
	sutpb "github.com/openconfig/attestz/test/enrollz/proto"
)

type mockEnrollzClient struct {
	epb.TpmEnrollzServiceClient
	getIakCertFn func(ctx context.Context, in *epb.GetIakCertRequest, opts ...grpc.CallOption) (*epb.GetIakCertResponse, error)
}

func (m *mockEnrollzClient) GetIakCert(ctx context.Context, in *epb.GetIakCertRequest, opts ...grpc.CallOption) (*epb.GetIakCertResponse, error) {
	return m.getIakCertFn(ctx, in, opts...)
}

// mockPKIProvider implements caservice.PKIProvider for unit testing.
type mockPKIProvider struct {
	deviceTrustBundleFn         func() *x509.CertPool
	ownerTrustBundleFn          func() *x509.CertPool
	issueOIAKFn                 func(iakPem string) (string, error)
	issueOIDevIDFn              func(idevidPem string) (string, error)
	generateClientCredentialsFn func() ([]byte, []byte, error)
}

func (m *mockPKIProvider) DeviceTrustBundle() *x509.CertPool {
	if m.deviceTrustBundleFn != nil {
		return m.deviceTrustBundleFn()
	}
	return nil
}

func (m *mockPKIProvider) OwnerTrustBundle() *x509.CertPool {
	if m.ownerTrustBundleFn != nil {
		return m.ownerTrustBundleFn()
	}
	return nil
}

func (m *mockPKIProvider) IssueOIAK(iakPem string) (string, error) {
	if m.issueOIAKFn != nil {
		return m.issueOIAKFn(iakPem)
	}
	return "MINTED_OIAK_PEM", nil
}

func (m *mockPKIProvider) IssueOIDevID(idevidPem string) (string, error) {
	if m.issueOIDevIDFn != nil {
		return m.issueOIDevIDFn(idevidPem)
	}
	return "MINTED_OIDEVID_PEM", nil
}

func (m *mockPKIProvider) GenerateClientCredentials() ([]byte, []byte, error) {
	if m.generateClientCredentialsFn != nil {
		return m.generateClientCredentialsFn()
	}
	return nil, nil, nil
}

func TestGetSerialNumber(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "Standard format with space",
			input: "SN: 12345678",
			want:  "12345678",
		},
		{
			name:  "Standard format without space",
			input: "SN:ABCD-9999",
			want:  "ABCD-9999",
		},
		{
			name:  "Plain serial without SN prefix",
			input: "SERIAL12345",
			want:  "SERIAL12345",
		},
		{
			name:  "Surrounding whitespace",
			input: "   SN:   XYZ-001   ",
			want:  "XYZ-001",
		},
		{
			name:  "Empty string",
			input: "",
			want:  "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := getSerialNumber(tc.input)
			if got != tc.want {
				t.Errorf("getSerialNumber(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func generateTestCertPEMWithEKU(t *testing.T, extKeyUsage []x509.ExtKeyUsage) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test Device",
			SerialNumber: "SN: 12345678",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtKeyUsage:           extKeyUsage,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestValidateCerts(t *testing.T) {
	// Verify that validateCerts (using ExtKeyUsageAny) accepts an IDevID cert without ServerAuth.
	noServerAuthIDevIDCertPEM := generateTestCertPEMWithEKU(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	fakePool := x509.NewCertPool()
	trustedPool := x509.NewCertPool()
	trustedPool.AppendCertsFromPEM([]byte(validTestCertPEMWithSN))
	trustedPool.AppendCertsFromPEM([]byte(testCertPEMWithDiffSN))
	trustedPool.AppendCertsFromPEM([]byte(certPEMWithoutSN))
	trustedPool.AppendCertsFromPEM([]byte(noServerAuthIDevIDCertPEM))
	validCardID := &cpb.ControlCardVendorId{
		ControlCardRole:   cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
		ControlCardSerial: "12345678",
	}
	s := &Service{}

	tests := []struct {
		name              string
		idevid            string
		iak               string
		controlCardID     *cpb.ControlCardVendorId
		deviceTrustBundle *x509.CertPool
		wantErrSub        string
	}{
		{
			name:              "Missing idevid cert",
			idevid:            "",
			iak:               dummyPEM,
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "missing certificate or trust bundle",
		},
		{
			name:              "Missing iak cert",
			idevid:            dummyPEM,
			iak:               "",
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "missing certificate or trust bundle",
		},
		{
			name:              "Nil trust bundle",
			idevid:            dummyPEM,
			iak:               dummyPEM,
			controlCardID:     validCardID,
			deviceTrustBundle: nil,
			wantErrSub:        "missing certificate or trust bundle",
		},
		{
			name:              "Nil control card ID",
			idevid:            validTestCertPEMWithSN,
			iak:               validTestCertPEMWithSN,
			controlCardID:     nil,
			deviceTrustBundle: trustedPool,
			wantErrSub:        "missing control card ID",
		},
		{
			name:              "Malformed idevid PEM",
			idevid:            "NOT-A-PEM-STRING",
			iak:               dummyPEM,
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "failed to decode IDevID PEM",
		},
		{
			name:              "Malformed iak PEM",
			idevid:            validTestCertPEMWithSN,
			iak:               "NOT-A-PEM-STRING",
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "failed to decode IAK PEM",
		},
		{
			name:              "Invalid cert DER bytes in IDevID",
			idevid:            invalidDERPEM,
			iak:               validTestCertPEMWithSN,
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "failed to parse IDevID cert",
		},
		{
			name:              "Invalid cert DER bytes in IAK",
			idevid:            validTestCertPEMWithSN,
			iak:               invalidDERPEM,
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "failed to parse IAK cert",
		},
		{
			name:              "Untrusted IDevID cert",
			idevid:            validTestCertPEMWithSN,
			iak:               validTestCertPEMWithSN,
			controlCardID:     validCardID,
			deviceTrustBundle: fakePool,
			wantErrSub:        "failed to verify IDevID",
		},
		{
			name:              "Empty serial number in certificates",
			idevid:            certPEMWithoutSN,
			iak:               certPEMWithoutSN,
			controlCardID:     validCardID,
			deviceTrustBundle: trustedPool,
			wantErrSub:        "certificate missing subject serial number",
		},
		{
			name:              "Serial number mismatch between IAK and IDevID",
			idevid:            validTestCertPEMWithSN,
			iak:               testCertPEMWithDiffSN,
			controlCardID:     validCardID,
			deviceTrustBundle: trustedPool,
			wantErrSub:        "serial number mismatch",
		},
		{
			name:   "Serial number mismatch with control card ID",
			idevid: validTestCertPEMWithSN,
			iak:    validTestCertPEMWithSN,
			controlCardID: &cpb.ControlCardVendorId{
				ControlCardRole:     cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
				ControlCardSerial:   "99999999",
				ChassisSerialNumber: "88888888",
			},
			deviceTrustBundle: trustedPool,
			wantErrSub:        "does not match control card serial",
		},
		{
			name:              "Valid certificates with matching control card serial",
			idevid:            validTestCertPEMWithSN,
			iak:               validTestCertPEMWithSN,
			controlCardID:     validCardID,
			deviceTrustBundle: trustedPool,
			wantErrSub:        "",
		},
		{
			name:   "Valid certificates with matching chassis serial number",
			idevid: validTestCertPEMWithSN,
			iak:    validTestCertPEMWithSN,
			controlCardID: &cpb.ControlCardVendorId{
				ControlCardRole:     cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
				ChassisSerialNumber: "12345678",
			},
			deviceTrustBundle: trustedPool,
			wantErrSub:        "",
		},
		{
			name:              "Valid IDevID without ServerAuth EKU",
			idevid:            noServerAuthIDevIDCertPEM,
			iak:               validTestCertPEMWithSN,
			controlCardID:     validCardID,
			deviceTrustBundle: trustedPool,
			wantErrSub:        "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := s.validateCerts(tc.idevid, tc.iak, tc.controlCardID, tc.deviceTrustBundle)
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("validateCerts() unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateCerts() expected error containing %q, got nil", tc.wantErrSub)
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Errorf("validateCerts() error = %v, want substring %q", err, tc.wantErrSub)
			}
		})
	}
}

func TestEnrollDevice_CredentialGenerationFailure(t *testing.T) {
	pkiProvider := &mockPKIProvider{
		deviceTrustBundleFn: func() *x509.CertPool { return x509.NewCertPool() },
		generateClientCredentialsFn: func() ([]byte, []byte, error) {
			return nil, nil, fmt.Errorf("vendor PKI engine credential failure")
		},
	}
	s := New(pkiProvider)
	req := &sutpb.EnrollDeviceRequest{
		IpAddress:        "127.0.0.1",
		Port:             "9999",
		ControlCardRoles: []cpb.ControlCardRole{cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
	}

	resp, err := s.EnrollDevice(context.Background(), req)
	if err == nil {
		t.Fatal("EnrollDevice() expected error, got nil")
	}
	if resp != nil {
		t.Errorf("EnrollDevice() resp = %v, want nil on dial failure", resp)
	}
	if !strings.Contains(err.Error(), "failed to generate client credentials") {
		t.Errorf("EnrollDevice() error = %v, want error containing 'failed to generate client credentials'", err)
	}
}

func TestEnrollDevice_MalformedClientCertificate(t *testing.T) {
	pkiProvider := &mockPKIProvider{
		deviceTrustBundleFn: func() *x509.CertPool { return x509.NewCertPool() },
		generateClientCredentialsFn: func() ([]byte, []byte, error) {
			return []byte("INVALID_CERT_PEM"), []byte("INVALID_KEY_PEM"), nil
		},
	}
	s := New(pkiProvider)
	req := &sutpb.EnrollDeviceRequest{
		IpAddress:        "127.0.0.1",
		Port:             "9999",
		ControlCardRoles: []cpb.ControlCardRole{cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
	}

	resp, err := s.EnrollDevice(context.Background(), req)
	if err == nil {
		t.Fatal("EnrollDevice() expected error, got nil")
	}
	if resp != nil {
		t.Errorf("EnrollDevice() resp = %v, want nil on dial failure", resp)
	}
	if !strings.Contains(err.Error(), "failed to parse client certificate") {
		t.Errorf("EnrollDevice() error = %v, want error containing 'failed to parse client certificate'", err)
	}
}

func TestEnrollDevice_EmptyControlCardRoles(t *testing.T) {
	s := New(&mockPKIProvider{})
	req := &sutpb.EnrollDeviceRequest{
		IpAddress: "127.0.0.1",
		Port:      "9999",
	}

	resp, err := s.EnrollDevice(context.Background(), req)
	if err == nil {
		t.Fatal("EnrollDevice() expected error for empty control_card_roles, got nil")
	}
	if resp != nil {
		t.Errorf("EnrollDevice() resp = %v, want nil", resp)
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("EnrollDevice() error code = %v, want %v", status.Code(err), codes.InvalidArgument)
	}
}

func TestIssueOwnerCerts_PKIFailure(t *testing.T) {
	mockPKI := &mockPKIProvider{
		issueOIAKFn: func(iakPem string) (string, error) {
			return "", fmt.Errorf("internal CA failure")
		},
	}
	s := New(mockPKI)
	iakResp := &epb.GetIakCertResponse{
		IakCert:    "TEST_IAK",
		IdevidCert: "TEST_IDEVID",
	}

	_, err := s.issueOwnerCerts(cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE, iakResp)
	if err == nil {
		t.Fatal("issueOwnerCerts() expected error, got nil")
	}
	if status.Code(err) != codes.Internal {
		t.Errorf("issueOwnerCerts() error code = %v, want %v", status.Code(err), codes.Internal)
	}
}

func TestFetchAndValidateControlCardCerts_AtomicCertRotationSupported(t *testing.T) {
	trustedPool := x509.NewCertPool()
	trustedPool.AppendCertsFromPEM([]byte(validTestCertPEMWithSN))
	s := New(&mockPKIProvider{
		deviceTrustBundleFn: func() *x509.CertPool { return trustedPool },
	})

	active := cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE
	standby := cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY

	tests := []struct {
		name                string
		roles               []cpb.ControlCardRole
		dutRespAtomicByCard map[cpb.ControlCardRole]bool
		wantCodes           map[cpb.ControlCardRole]codes.Code
	}{
		{
			name:                "Single control card with atomic_cert_rotation_supported=false succeeds",
			roles:               []cpb.ControlCardRole{active},
			dutRespAtomicByCard: map[cpb.ControlCardRole]bool{active: false},
			wantCodes:           map[cpb.ControlCardRole]codes.Code{active: codes.OK},
		},
		{
			name:                "Single control card with atomic_cert_rotation_supported=true succeeds",
			roles:               []cpb.ControlCardRole{active},
			dutRespAtomicByCard: map[cpb.ControlCardRole]bool{active: true},
			wantCodes:           map[cpb.ControlCardRole]codes.Code{active: codes.OK},
		},
		{
			name:                "Multiple control cards with atomic_cert_rotation_supported=true on both cards succeeds",
			roles:               []cpb.ControlCardRole{active, standby},
			dutRespAtomicByCard: map[cpb.ControlCardRole]bool{active: true, standby: true},
			wantCodes:           map[cpb.ControlCardRole]codes.Code{active: codes.OK, standby: codes.OK},
		},
		{
			name:                "Multiple control cards with atomic_cert_rotation_supported=false on both cards fails",
			roles:               []cpb.ControlCardRole{active, standby},
			dutRespAtomicByCard: map[cpb.ControlCardRole]bool{active: false, standby: false},
			wantCodes: map[cpb.ControlCardRole]codes.Code{
				active:  codes.FailedPrecondition,
				standby: codes.FailedPrecondition,
			},
		},
		{
			name:                "Multiple control cards with mismatched atomic_cert_rotation_supported fails",
			roles:               []cpb.ControlCardRole{active, standby},
			dutRespAtomicByCard: map[cpb.ControlCardRole]bool{active: true, standby: false},
			wantCodes: map[cpb.ControlCardRole]codes.Code{
				active:  codes.OK,
				standby: codes.FailedPrecondition,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &mockEnrollzClient{
				getIakCertFn: func(ctx context.Context, in *epb.GetIakCertRequest, opts ...grpc.CallOption) (*epb.GetIakCertResponse, error) {
					role := in.GetControlCardSelection().GetRole()
					return &epb.GetIakCertResponse{
						ControlCardId: &cpb.ControlCardVendorId{
							ControlCardRole:   role,
							ControlCardSerial: "12345678",
						},
						IakCert:                     validTestCertPEMWithSN,
						IdevidCert:                  validTestCertPEMWithSN,
						AtomicCertRotationSupported: tc.dutRespAtomicByCard[role],
					}, nil
				},
			}
			requireAtomic := len(tc.roles) > 1
			for _, role := range tc.roles {
				_, err := s.fetchAndValidateControlCardCerts(context.Background(), client, role, requireAtomic)
				if status.Code(err) != tc.wantCodes[role] {
					t.Errorf("fetchAndValidateControlCardCerts(%v) code = %v, want %v (err: %v)", role, status.Code(err), tc.wantCodes[role], err)
				}
			}
		})
	}
}

// testCA issues certificates for TLS tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Vendor CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() error: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

// issue returns the PEM-encoded certificate and private key of a new device leaf without SANs.
func (ca *testCA) issue(t *testing.T, extKeyUsage []x509.ExtKeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Test Device", SerialNumber: "12345678"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  extKeyUsage,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() error: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

type fakeEnrollzServer struct {
	epb.UnimplementedTpmEnrollzServiceServer
	iakCertPEM    string
	idevidCertPEM string
}

func (f *fakeEnrollzServer) GetIakCert(_ context.Context, req *epb.GetIakCertRequest) (*epb.GetIakCertResponse, error) {
	return &epb.GetIakCertResponse{
		ControlCardId: &cpb.ControlCardVendorId{
			ControlCardRole:   req.GetControlCardSelection().GetRole(),
			ControlCardSerial: "12345678",
		},
		IakCert:    f.iakCertPEM,
		IdevidCert: f.idevidCertPEM,
	}, nil
}

func (f *fakeEnrollzServer) RotateOIakCert(context.Context, *epb.RotateOIakCertRequest) (*epb.RotateOIakCertResponse, error) {
	return &epb.RotateOIakCertResponse{}, nil
}

// TestEnrollDevice_DUTServerCert covers TLS verification of the IDevID cert presented by the DUT.
func TestEnrollDevice_DUTServerCert(t *testing.T) {
	trustedCA := newTestCA(t)
	untrustedCA := newTestCA(t)

	tests := []struct {
		name       string
		ca         *testCA
		eku        []x509.ExtKeyUsage
		wantCode   codes.Code
		wantErrSub string
	}{
		{
			name:     "clientAuth EKU without IP SAN",
			ca:       trustedCA,
			eku:      []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			wantCode: codes.OK,
		},
		{
			name:     "serverAuth EKU without IP SAN",
			ca:       trustedCA,
			eku:      []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			wantCode: codes.OK,
		},
		{
			name:       "Untrusted CA",
			ca:         untrustedCA,
			eku:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			wantCode:   codes.Unavailable,
			wantErrSub: "failed to verify DUT TLS certificate",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idevidPEM, idevidKeyPEM := tc.ca.issue(t, tc.eku)
			iakPEM, _ := tc.ca.issue(t, nil)
			serverCert, err := tls.X509KeyPair(idevidPEM, idevidKeyPEM)
			if err != nil {
				t.Fatalf("tls.X509KeyPair() error: %v", err)
			}
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen() error: %v", err)
			}
			server := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&serverCert)))
			epb.RegisterTpmEnrollzServiceServer(server, &fakeEnrollzServer{
				iakCertPEM:    string(iakPEM),
				idevidCertPEM: string(idevidPEM),
			})
			go func() { _ = server.Serve(lis) }()
			t.Cleanup(server.Stop)

			trustBundle := x509.NewCertPool()
			trustBundle.AddCert(trustedCA.cert)
			s := New(&mockPKIProvider{
				deviceTrustBundleFn: func() *x509.CertPool { return trustBundle },
				generateClientCredentialsFn: func() ([]byte, []byte, error) {
					certPEM, keyPEM := trustedCA.issue(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
					return certPEM, keyPEM, nil
				},
			})

			host, port, err := net.SplitHostPort(lis.Addr().String())
			if err != nil {
				t.Fatalf("net.SplitHostPort() error: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp, err := s.EnrollDevice(ctx, &sutpb.EnrollDeviceRequest{
				IpAddress:        host,
				Port:             port,
				ControlCardRoles: []cpb.ControlCardRole{cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
			})
			if err != nil {
				t.Fatalf("EnrollDevice() unexpected error: %v", err)
			}
			if len(resp.GetCardResults()) != 1 {
				t.Fatalf("EnrollDevice() returned %d card results, want 1", len(resp.GetCardResults()))
			}
			got := resp.GetCardResults()[0].GetStatus()
			if codes.Code(got.GetCode()) != tc.wantCode || !strings.Contains(got.GetMessage(), tc.wantErrSub) {
				t.Errorf("EnrollDevice() card status = %v, want code %v and message containing %q", got, tc.wantCode, tc.wantErrSub)
			}
		})
	}
}
