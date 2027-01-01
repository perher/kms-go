/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package crypto

import (
	cryptoapi "github.com/perher/kms-go/spi/crypto"
)

// SignFunc mocks Crypto's Sign() function, it's useful for executing custom signing with the help of SignKey.
type SignFunc func([]byte, any) ([]byte, error)

// Crypto mock.
type Crypto struct {
	EncryptValue             []byte
	EncryptNonceValue        []byte
	EncryptErr               error
	DecryptValue             []byte
	DecryptErr               error
	SignValue                []byte
	SignKey                  []byte
	SignFn                   SignFunc
	SignErr                  error
	VerifyErr                error
	ComputeMACValue          []byte
	ComputeMACErr            error
	VerifyMACErr             error
	WrapValue                *cryptoapi.RecipientWrappedKey
	WrapError                error
	UnwrapValue              []byte
	UnwrapError              error
	BlindValue               [][]byte
	BlindError               error
	GetCorrectnessProofValue []byte
	GetCorrectnessProofError error
	SignWithSecretsValue     []byte
	SignWithSecretsProof     []byte
	SignWithSecretsError     error
}

// Encrypt returns mocked values and a mocked error.
func (c *Crypto) Encrypt(msg, aad []byte, kh any) ([]byte, []byte, error) {
	return c.EncryptValue, c.EncryptNonceValue, c.EncryptErr
}

// Decrypt returns a mocked value and a mocked error.
func (c *Crypto) Decrypt(cipher, aad, nonce []byte, kh any) ([]byte, error) {
	return c.DecryptValue, c.DecryptErr
}

// Sign returns a mocked value and a mocked error.
func (c *Crypto) Sign(msg []byte, kh any) ([]byte, error) {
	if c.SignFn != nil {
		return c.SignFn(msg, c.SignKey)
	}

	return c.SignValue, c.SignErr
}

// Verify returns a mocked value.
func (c *Crypto) Verify(signature, msg []byte, kh any) error {
	return c.VerifyErr
}

// ComputeMAC returns a mocked value and a mocked error.
func (c *Crypto) ComputeMAC(data []byte, kh any) ([]byte, error) {
	return c.ComputeMACValue, c.ComputeMACErr
}

// VerifyMAC returns a mocked value.
func (c *Crypto) VerifyMAC(mac, data []byte, kh any) error {
	return c.VerifyMACErr
}

// WrapKey returns a mocked value.
func (c *Crypto) WrapKey(cek, apu, apv []byte, recPubKey *cryptoapi.PublicKey,
	wrapKeyOpts ...cryptoapi.WrapKeyOpts) (*cryptoapi.RecipientWrappedKey, error) {
	return c.WrapValue, c.WrapError
}

// UnwrapKey returns a mocked value.
func (c *Crypto) UnwrapKey(recWK *cryptoapi.RecipientWrappedKey, kh any,
	wrapKeyOpts ...cryptoapi.WrapKeyOpts) ([]byte, error) {
	return c.UnwrapValue, c.UnwrapError
}
