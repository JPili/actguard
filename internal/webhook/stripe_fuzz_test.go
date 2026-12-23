package webhook

import (
	"strings"
	"testing"
	"time"
)

func FuzzVerifySignature(f *testing.F) {
	now := time.Unix(1734400000, 0).UTC()
	validBody := []byte(`{"id":"evt_fuzz","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":1000,"currency":"usd"}}}`)
	validSecret := "whsec_test_fuzz_secret"

	f.Add(validBody, ComputeSignature(validBody, validSecret, now.Unix()), validSecret, int32(0))
	f.Add(validBody, ComputeSignature(validBody, validSecret, now.Unix()+300), validSecret, int32(300))
	f.Add(validBody, ComputeSignature(validBody, validSecret, now.Unix()-300), validSecret, int32(-300))
	f.Add(validBody, ComputeSignature(validBody, validSecret, now.Unix()+301), validSecret, int32(301))
	f.Add(validBody, "", validSecret, int32(-301))
	f.Add([]byte("{}"), "t=1734400000,v1="+strings.Repeat("0", 64), validSecret, int32(10))
	f.Add([]byte("\xff\xfe"), "t=1,t=2,v1=badhex", "", int32(0))
	f.Add([]byte{}, "v1=,t=-1", "s", int32(-1734400000))

	f.Fuzz(func(t *testing.T, rawBody []byte, sigHeader, secret string, offsetSec int32) {
		_, _, _ = ParseStripeSignature(sigHeader)
		_, _ = VerifySignature(rawBody, sigHeader, secret, now)

		ts := now.Unix() + int64(offsetSec)
		validSig := ComputeSignature(rawBody, secret, ts)
		gotTime, err := VerifySignature(rawBody, validSig, secret, now)

		absDiff := ts - now.Unix()
		if absDiff < 0 {
			absDiff = -absDiff
		}
		withinTolerance := ts > 0 && absDiff <= int64(TimestampTolerance/time.Second)

		if withinTolerance {
			if err != nil {
				t.Fatalf("expected valid signature to verify within +/-300s (ts=%d, now=%d): %v", ts, now.Unix(), err)
			}
			if gotTime.Unix() != ts {
				t.Fatalf("verified timestamp mismatch: got %d, want %d", gotTime.Unix(), ts)
			}
		} else if err == nil {
			t.Fatalf("expected timestamp outside tolerance or non-positive to fail (ts=%d, now=%d)", ts, now.Unix())
		}

		tampered := append([]byte(nil), rawBody...)
		if len(tampered) == 0 {
			tampered = []byte{0x01}
		} else {
			tampered[0] ^= 0x01
		}
		if _, terr := VerifySignature(tampered, validSig, secret, now); terr == nil {
			t.Fatalf("expected tampered body to fail verification")
		}

		if _, werr := VerifySignature(rawBody, validSig, secret+"_wrong", now); werr == nil {
			t.Fatalf("expected wrong secret to fail verification")
		}
	})
}
