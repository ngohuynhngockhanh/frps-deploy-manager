package crypto

import "testing"

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("NhapHang123@")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	ok, err := VerifyPassword("NhapHang123@", hash)
	if err != nil || !ok {
		t.Fatalf("verify correct: ok=%v err=%v", ok, err)
	}
	bad, err := VerifyPassword("wrong", hash)
	if err != nil || bad {
		t.Fatalf("verify wrong: bad=%v err=%v", bad, err)
	}
}

func TestVerifyRejectsBadFormat(t *testing.T) {
	cases := []string{
		"not-a-phc-string",
		"$bcrypt$v=19$m=65536,t=3,p=2$AAAA$BBBB",
		"$argon2id$v=bad$m=65536,t=3,p=2$AAAA$BBBB",
		"$argon2id$v=19$badparams$AAAA$BBBB",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$BBBB",
		"$argon2id$v=19$m=65536,t=3,p=2$AAAA$!!!",
	}
	for _, tc := range cases {
		if ok, err := VerifyPassword("x", tc); err == nil || ok {
			t.Fatalf("expected error on malformed hash %q, got ok=%v err=%v", tc, ok, err)
		}
	}
}
