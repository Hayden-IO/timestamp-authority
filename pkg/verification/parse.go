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
	"encoding/asn1"
	"fmt"

	"github.com/digitorus/timestamp"
)

// maxDERDepth is the deepest nesting checkDER accepts. Timestamp responses
// nest far less than this.
const maxDERDepth = 64

// checkDER returns an error unless der is a series of DER elements. It checks
// the tag and length of every nested element, but not the contents of primitive
// values or the order of SET elements.
func checkDER(der []byte, depth int) error {
	if depth > maxDERDepth {
		return fmt.Errorf("ASN.1 nesting exceeds %d levels", maxDERDepth)
	}
	for len(der) > 0 {
		// Unmarshal rejects indefinite and non-minimal lengths, but does not
		// look inside a RawValue.
		var element asn1.RawValue
		rest, err := asn1.Unmarshal(der, &element)
		if err != nil {
			return err
		}
		if element.IsCompound {
			// DER requires string types to use the primitive form. SEQUENCE and
			// SET are the only constructed universal types in a response.
			if element.Class == asn1.ClassUniversal && element.Tag != asn1.TagSequence && element.Tag != asn1.TagSet {
				return fmt.Errorf("constructed encoding of ASN.1 universal tag %d", element.Tag)
			}
			if err := checkDER(element.Bytes, depth+1); err != nil {
				return err
			}
		}
		der = rest
	}
	return nil
}

// ParseTimestampResponse parses a DER-encoded timestamp response. RFC 3161
// requires DER, but timestamp.ParseResponse also accepts BER inside the token.
// This function does not verify the response against a certificate chain.
func ParseTimestampResponse(der []byte) (*timestamp.Timestamp, error) {
	if err := checkDER(der, 0); err != nil {
		return nil, fmt.Errorf("invalid DER: %w", err)
	}
	return timestamp.ParseResponse(der)
}
