// SPDX-License-Identifier: BUSL-1.1
// Independent check of a vc+cose credential: COSE parsing by veraison/go-cose,
// ML-DSA-65 by the Go standard library. Nothing of Viper PQ Chain is linked.
package main

import (
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/veraison/go-cose"
)

const algMLDSA65 = cose.Algorithm(-49) // RFC 9964

type verifier struct{ pk *mldsa.PublicKey }

func (v verifier) Algorithm() cose.Algorithm { return algMLDSA65 }
func (v verifier) Verify(content, signature []byte) error {
	return mldsa.Verify(v.pk, content, signature, nil)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: vcverify <file.vc.cose> <ml-dsa-65 public key, hex>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	check(err)
	raw, err := hex.DecodeString(strings.TrimSpace(os.Args[2]))
	check(err)
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	check(err)
	var msg cose.Sign1Message
	check(msg.UnmarshalCBOR(data))
	alg, err := msg.Headers.Protected.Algorithm()
	check(err)
	fmt.Printf("alg: %d\n", int64(alg))
	for _, label := range []int64{3, 4, 16} {
		if v, ok := msg.Headers.Protected[label]; ok {
			if b, isBytes := v.([]byte); isBytes {
				fmt.Printf("protected[%d]: h'%s'\n", label, hex.EncodeToString(b))
			} else {
				fmt.Printf("protected[%d]: %v\n", label, v)
			}
		}
	}
	fmt.Printf("payload: %d bytes, signature: %d bytes\n", len(msg.Payload), len(msg.Signature))
	check(msg.Verify(nil, verifier{pk}))
	fmt.Println("SIGNATURE OK (go-cose + crypto/mldsa)")
	if len(os.Getenv("PAYLOAD_OUT")) > 0 {
		check(os.WriteFile(os.Getenv("PAYLOAD_OUT"), msg.Payload, 0o644))
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}
