//
// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package verification

import (
	"bytes"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v2/pkg/client/mock"
	ts "github.com/sigstore/timestamp-authority/v2/pkg/generated/client/timestamp"
)

func TestCheckDER(t *testing.T) {
	nested := func(depth int) []byte {
		der := []byte{0x05, 0x00}
		for range depth {
			var err error
			der, err = asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: der})
			if err != nil {
				t.Fatalf("failed to marshal sequence: %v", err)
			}
		}
		return der
	}

	tests := []struct {
		name    string
		input   []byte
		wantErr bool
	}{
		{name: "sequence", input: []byte{0x30, 0x03, 0x02, 0x01, 0x01}},
		{name: "context-specific constructed", input: []byte{0xa0, 0x02, 0x05, 0x00}},
		{name: "maximum nesting", input: nested(maxDERDepth)},
		{name: "excessive nesting", input: nested(maxDERDepth + 1), wantErr: true},
		{name: "indefinite length", input: []byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, wantErr: true},
		{name: "nested indefinite length", input: []byte{0x30, 0x06, 0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, wantErr: true},
		{name: "nested non-minimal length", input: []byte{0x30, 0x04, 0x04, 0x81, 0x01, 0x41}, wantErr: true},
		{name: "constructed octet string", input: []byte{0x24, 0x03, 0x04, 0x01, 0x41}, wantErr: true},
		{name: "child longer than parent", input: []byte{0x30, 0x02, 0x04, 0x01, 0x41}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkDER(tc.input, 0); (err != nil) != tc.wantErr {
				t.Errorf("checkDER() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseTimestampResponse(t *testing.T) {
	tsClient, err := mock.NewTSAClient(mock.TSAClientOptions{Message: []byte("TestRequest")})
	if err != nil {
		t.Fatalf("failed to create mock TSA client: %v", err)
	}
	var der bytes.Buffer
	if _, _, err := tsClient.Timestamp.GetTimestampResponse(ts.NewGetTimestampResponseParams(), &der); err != nil {
		t.Fatalf("failed to create timestamp response: %v", err)
	}
	if _, err := ParseTimestampResponse(der.Bytes()); err != nil {
		t.Fatalf("unexpected error parsing DER response: %v", err)
	}

	// Re-encode the token's content with an indefinite length
	var response struct {
		Status asn1.RawValue
		Token  struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue
		}
	}
	if _, err := asn1.Unmarshal(der.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	content := append([]byte{0xa0, 0x80}, response.Token.Content.Bytes...)
	response.Token.Content = asn1.RawValue{FullBytes: append(content, 0x00, 0x00)}
	ber, err := asn1.Marshal(response)
	if err != nil {
		t.Fatalf("failed to marshal response: %v", err)
	}

	if _, err := timestamp.ParseResponse(ber); err != nil {
		t.Fatalf("expected BER response to be parseable: %v", err)
	}
	if _, err := ParseTimestampResponse(ber); err == nil || !strings.Contains(err.Error(), "invalid DER") {
		t.Errorf("expected BER response to be rejected, got: %v", err)
	}
}
