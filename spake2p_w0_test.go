package gomat

import (
	"encoding/hex"
	"testing"
)

func TestGenWKeepsLeadingZeroOfW0(t *testing.T) {
	salt, _ := hex.DecodeString("697218bd90251bc33989e8fd93f7bfb6bf51890a18c655b0f3b2018313fb613c")
	ctx := NewSpaceCtx()
	ctx.Gen_w(20202021, salt, 1000)
	want := "00229a92258eb14e4120647286d6b389e9f4881d1ea58ecd4d406e8b624ed846"
	if got := hex.EncodeToString(ctx.W0); got != want {
		t.Fatalf("W0 = %s, want %s", got, want)
	}
}
