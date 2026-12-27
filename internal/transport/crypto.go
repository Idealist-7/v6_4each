package transport

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errReplayPacket = errors.New("replay or too-old packet nonce")
	errAuthFailed   = errors.New("packet authentication failed")
	lastInitBase    atomic.Uint64
)

func nextCounterBase() uint64 {
	base := uint64(time.Now().UnixMicro()) << 8
	for {
		prev := lastInitBase.Load()
		if base <= prev {
			base = prev + 65536
		}
		if lastInitBase.CompareAndSwap(prev, base) {
			return base
		}
	}
}

// SessionCrypto derives symmetric directional AES-256-GCM AEAD ciphers from X25519 keys
// and enforces 64-packet sliding-window replay protection.
type SessionCrypto struct {
	txKey     [32]byte
	rxKey     [32]byte
	txAEAD    cipher.AEAD
	rxAEAD    cipher.AEAD
	txDirTag  [4]byte
	rxDirTag  [4]byte
	txCounter atomic.Uint64

	rxMu     sync.Mutex
	rxMaxSeq uint64
	rxBitmap uint64
	rxSeen   bool
}

// NewSessionCrypto computes directional TX/RX AES-256-GCM ciphers from local private and peer public keys.
func NewSessionCrypto(localPriv [32]byte, remotePub [32]byte) (*SessionCrypto, error) {
	priv, err := ecdh.X25519().NewPrivateKey(localPriv[:])
	if err != nil {
		return nil, fmt.Errorf("invalid local private key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(remotePub[:])
	if err != nil {
		return nil, fmt.Errorf("invalid remote public key: %w", err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("ecdh failed: %w", err)
	}

	localPub := priv.PublicKey().Bytes()
	var lo, hi []byte
	localIsLow := bytes.Compare(localPub, remotePub[:]) <= 0
	if localIsLow {
		lo, hi = localPub, remotePub[:]
	} else {
		lo, hi = remotePub[:], localPub
	}

	derive := func(label string) [32]byte {
		h := sha256.New()
		h.Write([]byte("v6_4each/aes256gcm/v2/"))
		h.Write([]byte(label))
		h.Write(secret)
		h.Write(lo)
		h.Write(hi)
		var key [32]byte
		copy(key[:], h.Sum(nil))
		return key
	}

	keyAtoB := derive("lo->hi")
	keyBtoA := derive("hi->lo")

	var txKey, rxKey [32]byte
	var sc SessionCrypto
	if localIsLow {
		txKey, rxKey = keyAtoB, keyBtoA
		sc.txDirTag = [4]byte{'L', 'O', 'H', 'I'}
		sc.rxDirTag = [4]byte{'H', 'I', 'L', 'O'}
	} else {
		txKey, rxKey = keyBtoA, keyAtoB
		sc.txDirTag = [4]byte{'H', 'I', 'L', 'O'}
		sc.rxDirTag = [4]byte{'L', 'O', 'H', 'I'}
	}
	sc.txKey = txKey
	sc.rxKey = rxKey

	txBlk, err := aes.NewCipher(txKey[:])
	if err != nil {
		return nil, err
	}
	rxBlk, err := aes.NewCipher(rxKey[:])
	if err != nil {
		return nil, err
	}
	if sc.txAEAD, err = cipher.NewGCM(txBlk); err != nil {
		return nil, err
	}
	if sc.rxAEAD, err = cipher.NewGCM(rxBlk); err != nil {
		return nil, err
	}
	sc.txCounter.Store(nextCounterBase())
	return &sc, nil
}

// DeriveStreamAEAD derives independent directional AES-256-GCM AEAD ciphers for a dedicated
// parallel bulk TCP stream so parallel streams never collide with the 64-packet UDP replay window.
func (sc *SessionCrypto) DeriveStreamAEAD(label string, salt []byte) (txAEAD, rxAEAD cipher.AEAD, err error) {
	deriveOne := func(base [32]byte) (cipher.AEAD, error) {
		h := sha256.New()
		h.Write([]byte("v6_4each/bulk-stream/v1/"))
		h.Write([]byte(label))
		h.Write(base[:])
		h.Write(salt)
		blk, err := aes.NewCipher(h.Sum(nil))
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	}
	txAEAD, err = deriveOne(sc.txKey)
	if err != nil {
		return nil, nil, err
	}
	rxAEAD, err = deriveOne(sc.rxKey)
	if err != nil {
		return nil, nil, err
	}
	return txAEAD, rxAEAD, nil
}

// NextCounter atomically reserves the next monotonic non-zero TX sequence number.
func (sc *SessionCrypto) NextCounter() uint64 {
	return sc.txCounter.Add(1)
}

// SealWithCounter encrypts plaintext with the given counter and binds AAD.
func (sc *SessionCrypto) SealWithCounter(counter uint64, aad, plaintext []byte) []byte {
	return sc.SealWithCounterInto(nil, counter, aad, plaintext)
}

// SealWithCounterInto encrypts plaintext in-place or into dst, returning the sealed slice.
// Callers may pass plaintext[:0] as dst for zero-allocation in-place AEAD sealing.
func (sc *SessionCrypto) SealWithCounterInto(dst []byte, counter uint64, aad, plaintext []byte) []byte {
	var nonce [12]byte
	copy(nonce[0:4], sc.txDirTag[:])
	binary.BigEndian.PutUint64(nonce[4:12], counter)
	return sc.txAEAD.Seal(dst, nonce[:], plaintext, aad)
}

// Open verifies anti-replay window and decrypts ciphertext into a newly allocated slice.
func (sc *SessionCrypto) Open(counter uint64, aad, ciphertext []byte) ([]byte, error) {
	return sc.openInto(nil, counter, aad, ciphertext)
}

// OpenInPlace verifies anti-replay window and decrypts ciphertext in-place into ciphertext[:0].
func (sc *SessionCrypto) OpenInPlace(counter uint64, aad, ciphertext []byte) ([]byte, error) {
	return sc.openInto(ciphertext[:0], counter, aad, ciphertext)
}

func (sc *SessionCrypto) openInto(dst []byte, counter uint64, aad, ciphertext []byte) ([]byte, error) {
	if !sc.checkWindow(counter) {
		return nil, errReplayPacket
	}
	var nonce [12]byte
	copy(nonce[0:4], sc.rxDirTag[:])
	binary.BigEndian.PutUint64(nonce[4:12], counter)
	plain, err := sc.rxAEAD.Open(dst, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, errAuthFailed
	}
	sc.commitWindow(counter)
	return plain, nil
}

func (sc *SessionCrypto) checkWindow(seq uint64) bool {
	if seq == 0 {
		return false
	}
	sc.rxMu.Lock()
	defer sc.rxMu.Unlock()
	if !sc.rxSeen {
		return true
	}
	if seq > sc.rxMaxSeq {
		return true
	}
	diff := sc.rxMaxSeq - seq
	if diff >= 64 {
		return false
	}
	return (sc.rxBitmap & (uint64(1) << diff)) == 0
}

func (sc *SessionCrypto) commitWindow(seq uint64) {
	sc.rxMu.Lock()
	defer sc.rxMu.Unlock()
	if !sc.rxSeen {
		sc.rxSeen = true
		sc.rxMaxSeq = seq
		sc.rxBitmap = 1
		return
	}
	if seq > sc.rxMaxSeq {
		shift := seq - sc.rxMaxSeq
		if shift >= 64 {
			sc.rxBitmap = 1
		} else {
			sc.rxBitmap = (sc.rxBitmap << shift) | 1
		}
		sc.rxMaxSeq = seq
		return
	}
	diff := sc.rxMaxSeq - seq
	if diff < 64 {
		sc.rxBitmap |= uint64(1) << diff
	}
}
