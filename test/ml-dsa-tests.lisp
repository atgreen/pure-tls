;;; test/ml-dsa-tests.lisp --- ML-DSA post-quantum signature tests
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; Tests for ML-DSA-44/65/87 (FIPS 204) post-quantum digital signatures.

(in-package #:pure-tls/test)

(def-suite ml-dsa-tests
  :description "Tests for ML-DSA (FIPS 204) post-quantum signatures")

(in-suite ml-dsa-tests)

;;;; FIPS 204 Known-Answer Tests (NIST ACVP)
;;;;
;;;; Before these existed the suite only checked that sign and verify agreed
;;;; with each other, which they did while both deviated from FIPS 204 in the
;;;; same ways: no signature produced elsewhere verified here, and none
;;;; produced here verified elsewhere.  These vectors pin the implementation
;;;; to the standard for every parameter set and interface.

(defun ml-dsa-acvp-vectors ()
  (with-open-file (in (asdf:system-relative-pathname
                       :pure-tls/test "test/ml-dsa/acvp-subset.sexp"))
    (let ((*read-eval* nil))
      (read in))))

(defun ml-dsa-hex (string)
  (ironclad:hex-string-to-byte-array string))

(defun ml-dsa-sha256-hex (bytes)
  (ironclad:byte-array-to-hex-string (ironclad:digest-sequence :sha256 bytes)))

(defun ml-dsa-test-params (ps)
  (ecase ps
    (44 pure-tls::*ml-dsa-44*)
    (65 pure-tls::*ml-dsa-65*)
    (87 pure-tls::*ml-dsa-87*)))

(test ml-dsa-acvp-keygen
  "ML-DSA.KeyGen_internal matches NIST ACVP keyGen vectors."
  (dolist (v (ml-dsa-acvp-vectors))
    (when (eq (getf v :kind) :keygen)
      (multiple-value-bind (pk sk)
          (pure-tls::ml-dsa-keygen (ml-dsa-test-params (getf v :ps))
                                   (ml-dsa-hex (getf v :seed)))
        (is (string-equal (ml-dsa-sha256-hex pk) (getf v :pk-sha256))
            "ML-DSA-~D keyGen tc ~D: public key" (getf v :ps) (getf v :tc))
        (is (string-equal (ml-dsa-sha256-hex sk) (getf v :sk-sha256))
            "ML-DSA-~D keyGen tc ~D: secret key" (getf v :ps) (getf v :tc))))))

(test ml-dsa-acvp-siggen
  "ML-DSA signing matches NIST ACVP sigGen vectors (deterministic and hedged;
external, internal and external-mu interfaces)."
  (dolist (v (ml-dsa-acvp-vectors))
    (when (eq (getf v :kind) :siggen)
      (let* ((params (ml-dsa-test-params (getf v :ps)))
             (sk (ml-dsa-hex (getf v :sk)))
             (rnd (ml-dsa-hex (getf v :rnd)))
             (sig (ecase (getf v :iface)
                    (:external
                     (pure-tls::ml-dsa-sign params sk (ml-dsa-hex (getf v :msg))
                                            :context (ml-dsa-hex (getf v :ctx))
                                            :randomizer rnd))
                    (:internal
                     (pure-tls::ml-dsa-sign-internal params sk (ml-dsa-hex (getf v :msg)) rnd))
                    (:mu
                     (pure-tls::ml-dsa-sign-internal params sk nil rnd
                                                     :mu (ml-dsa-hex (getf v :mu)))))))
        (is (and sig (string-equal (ml-dsa-sha256-hex sig) (getf v :sig-sha256)))
            "ML-DSA-~D sigGen ~A tc ~D" (getf v :ps) (getf v :iface) (getf v :tc))))))

(test ml-dsa-acvp-sigver
  "ML-DSA verification matches NIST ACVP sigVer vectors, accepting the valid
signatures and rejecting each kind of modification."
  (dolist (v (ml-dsa-acvp-vectors))
    (when (eq (getf v :kind) :sigver)
      (let* ((params (ml-dsa-test-params (getf v :ps)))
             (pk (ml-dsa-hex (getf v :pk)))
             (sig (ml-dsa-hex (getf v :sig)))
             (result (ecase (getf v :iface)
                       (:external
                        (pure-tls::ml-dsa-verify params pk (ml-dsa-hex (getf v :msg)) sig
                                                 :context (ml-dsa-hex (getf v :ctx))))
                       (:internal
                        (pure-tls::ml-dsa-verify-internal params pk (ml-dsa-hex (getf v :msg)) sig))
                       (:mu
                        (pure-tls::ml-dsa-verify-internal params pk nil sig
                                                          :mu (ml-dsa-hex (getf v :mu)))))))
        (is (eq (and result t) (getf v :pass))
            "ML-DSA-~D sigVer ~A tc ~D (~A)"
            (getf v :ps) (getf v :iface) (getf v :tc) (getf v :reason))))))

;;;; Parameter sets

(test ml-dsa-parameter-set-sizes
  "Derived encoding sizes match FIPS 204 Table 2."
  (loop for (params pk sk sig) in (list (list pure-tls::*ml-dsa-44* 1312 2560 2420)
                                        (list pure-tls::*ml-dsa-65* 1952 4032 3309)
                                        (list pure-tls::*ml-dsa-87* 2592 4896 4627))
        do (is (= (pure-tls::ml-dsa-params-pk-size params) pk))
           (is (= (pure-tls::ml-dsa-params-sk-size params) sk))
           (is (= (pure-tls::ml-dsa-params-sig-size params) sig))))

(test ml-dsa-44-and-87-roundtrip
  "ML-DSA-44 and ML-DSA-87 sign/verify round trip with the empty-context
wrappers, and reject a signature under the wrong parameter set."
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7))
        (msg (pure-tls::string-to-octets "Merkle tree cosignature")))
    (multiple-value-bind (pk sk) (pure-tls::ml-dsa-44-keygen seed)
      (is (= (length pk) 1312))
      (let ((sig (pure-tls::ml-dsa-44-sign sk msg)))
        (is (= (length sig) 2420))
        (is-true (pure-tls::ml-dsa-44-verify pk msg sig))
        (is-false (pure-tls::ml-dsa-65-verify pk msg sig))))
    (multiple-value-bind (pk sk) (pure-tls::ml-dsa-87-keygen seed)
      (is (= (length pk) 2592))
      (let ((sig (pure-tls::ml-dsa-87-sign sk msg)))
        (is (= (length sig) 4627))
        (is-true (pure-tls::ml-dsa-87-verify pk msg sig))))))

(test ml-dsa-context-separates-signatures
  "A signature made under one context string does not verify under another,
nor under the empty context the TLS and X.509 wrappers use."
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9))
        (msg (pure-tls::string-to-octets "message"))
        (ctx (pure-tls::string-to-octets "ctx")))
    (multiple-value-bind (pk sk) (pure-tls::ml-dsa-44-keygen seed)
      (let ((sig (pure-tls::ml-dsa-sign pure-tls::*ml-dsa-44* sk msg :context ctx)))
        (is-true (pure-tls::ml-dsa-verify pure-tls::*ml-dsa-44* pk msg sig :context ctx))
        (is-false (pure-tls::ml-dsa-44-verify pk msg sig))
        (is-false (pure-tls::ml-dsa-verify
                   pure-tls::*ml-dsa-44* pk msg sig
                   :context (pure-tls::string-to-octets "ctY")))))))

;;;; ML-DSA-65 Key Generation Tests

(test ml-dsa-65-keygen-sizes
  "Test ML-DSA-65 key generation produces correct sizes"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      ;; Check public key size (FIPS 204: 1952 bytes for ML-DSA-65)
      (is (= (length pk) 1952)
          "Public key should be 1952 bytes")
      ;; Check secret key size (FIPS 204: 4032 bytes for ML-DSA-65)
      (is (= (length sk) 4032)
          "Secret key should be 4032 bytes"))))

(test ml-dsa-65-keygen-deterministic
  "Test ML-DSA-65 key generation is deterministic"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk1 sk1)
        (pure-tls::ml-dsa-65-keygen seed)
      (multiple-value-bind (pk2 sk2)
          (pure-tls::ml-dsa-65-keygen seed)
        (is (bytes-equal pk1 pk2)
            "Same seed should produce same public key")
        (is (bytes-equal sk1 sk2)
            "Same seed should produce same secret key")))))

(test ml-dsa-65-keygen-different-seeds
  "Test ML-DSA-65 key generation produces different keys for different seeds"
  (let ((seed1 (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x11))
        (seed2 (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x22)))
    (multiple-value-bind (pk1 sk1)
        (pure-tls::ml-dsa-65-keygen seed1)
      (declare (ignore sk1))
      (multiple-value-bind (pk2 sk2)
          (pure-tls::ml-dsa-65-keygen seed2)
        (declare (ignore sk2))
        (is (not (bytes-equal pk1 pk2))
            "Different seeds should produce different public keys")))))

;;;; ML-DSA-65 Signature Tests

(test ml-dsa-65-signature-size
  "Test ML-DSA-65 signature has correct size"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      (declare (ignore pk))
      (let* ((msg (pure-tls::string-to-octets "Test message"))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer)))
        ;; Check signature size (FIPS 204: 3309 bytes for ML-DSA-65)
        (is (= (length sig) 3309)
            "Signature should be 3309 bytes")))))

(test ml-dsa-65-sign-verify-roundtrip
  "Test ML-DSA-65 sign and verify roundtrip"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      (let* ((msg (pure-tls::string-to-octets "Hello, post-quantum world!"))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer)))
        (is (pure-tls::ml-dsa-65-verify pk msg sig)
            "Valid signature should verify")))))

(test ml-dsa-65-verify-different-messages
  "Test ML-DSA-65 verification with different message lengths"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      ;; Empty message
      (let* ((msg (make-array 0 :element-type '(unsigned-byte 8)))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer)))
        (is (pure-tls::ml-dsa-65-verify pk msg sig)
            "Empty message signature should verify"))
      ;; Short message
      (let* ((msg (pure-tls::string-to-octets "Hi"))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer)))
        (is (pure-tls::ml-dsa-65-verify pk msg sig)
            "Short message signature should verify"))
      ;; Long message
      (let* ((msg (make-array 10000 :element-type '(unsigned-byte 8)
                              :initial-element #xAB))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer)))
        (is (pure-tls::ml-dsa-65-verify pk msg sig)
            "Long message signature should verify")))))

(test ml-dsa-65-deterministic-signing
  "Test ML-DSA-65 hedged signing with explicit randomness"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (rnd (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x99)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      (declare (ignore pk))
      (let* ((msg (pure-tls::string-to-octets "Test message"))
             (sig1 (pure-tls::ml-dsa-65-sign sk msg rnd))
             (sig2 (pure-tls::ml-dsa-65-sign sk msg rnd)))
        (is (bytes-equal sig1 sig2)
            "Same randomness should produce same signature")))))

;;;; ML-DSA-65 Signature Rejection Tests

(test ml-dsa-65-reject-modified-signature
  "Test ML-DSA-65 rejects modified signature"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      (let* ((msg (pure-tls::string-to-octets "Test message"))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer))
             (bad-sig (copy-seq sig)))
        ;; Flip a bit in the signature
        (setf (aref bad-sig 100) (logxor (aref bad-sig 100) #xff))
        (is (not (pure-tls::ml-dsa-65-verify pk msg bad-sig))
            "Modified signature should not verify")))))

(test ml-dsa-65-reject-modified-message
  "Test ML-DSA-65 rejects signature for modified message"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      (let* ((msg (pure-tls::string-to-octets "Original message"))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer))
             (bad-msg (pure-tls::string-to-octets "Modified message")))
        (is (not (pure-tls::ml-dsa-65-verify pk bad-msg sig))
            "Signature for different message should not verify")))))

(test ml-dsa-65-reject-wrong-public-key
  "Test ML-DSA-65 rejects signature with wrong public key"
  (let ((seed1 (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (seed2 (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x43))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk1 sk1)
        (pure-tls::ml-dsa-65-keygen seed1)
      (declare (ignore pk1))
      (multiple-value-bind (pk2 sk2)
          (pure-tls::ml-dsa-65-keygen seed2)
        (declare (ignore sk2))
        (let* ((msg (pure-tls::string-to-octets "Test message"))
               (sig (pure-tls::ml-dsa-65-sign sk1 msg randomizer)))
          (is (not (pure-tls::ml-dsa-65-verify pk2 msg sig))
              "Signature should not verify with wrong public key"))))))

(test ml-dsa-65-reject-truncated-signature
  "Test ML-DSA-65 rejects truncated signature"
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
        (randomizer (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x55)))
    (multiple-value-bind (pk sk)
        (pure-tls::ml-dsa-65-keygen seed)
      (let* ((msg (pure-tls::string-to-octets "Test message"))
             (sig (pure-tls::ml-dsa-65-sign sk msg randomizer))
             (truncated-sig (subseq sig 0 3000)))
        (is (not (pure-tls::ml-dsa-65-verify pk msg truncated-sig))
            "Truncated signature should not verify")))))

;;;; ML-DSA Polynomial Arithmetic Tests

(test ml-dsa-poly-mul-schoolbook
  "Test ML-DSA schoolbook polynomial multiplication"
  ;; Test that multiplication is consistent
  (let ((a (pure-tls::make-ml-dsa-poly))
        (b (pure-tls::make-ml-dsa-poly)))
    ;; Set some non-trivial values
    (dotimes (i 256)
      (setf (aref a i) (mod (* i 17) pure-tls::+ml-dsa-q+))
      (setf (aref b i) (mod (* i 23) pure-tls::+ml-dsa-q+)))
    ;; Test that a * b gives consistent results
    (let ((c1 (pure-tls::ml-dsa-poly-mul-schoolbook a b))
          (c2 (pure-tls::ml-dsa-poly-mul-schoolbook a b)))
      (is (every #'= c1 c2)
          "Polynomial multiplication should be deterministic"))))

(test ml-dsa-ntt-matches-schoolbook
  "The NTT multiply must agree with the schoolbook reference exactly.

   ML-DSA-POLY-MUL-NTT replaced ML-DSA-POLY-MUL-SCHOOLBOOK on the signature
   paths (77ms -> ~2ms per verification).  There are no FIPS 204 known-answer
   vectors in this suite, so the schoolbook implementation IS the reference:
   this test is what makes the substitution trustworthy.  Any divergence means
   the NTT, the zeta table, or the inverse scaling is wrong."
  (dotimes (trial 25)
    (let ((a (pure-tls::make-ml-dsa-poly))
          (b (pure-tls::make-ml-dsa-poly)))
      ;; Deterministic but structurally varied inputs spanning [0, q).
      (dotimes (i 256)
        (setf (aref a i) (mod (* (+ i 1) (+ trial 7) 2654435761) pure-tls::+ml-dsa-q+)
              (aref b i) (mod (* (+ i 3) (+ trial 11) 40503) pure-tls::+ml-dsa-q+)))
      (is (equalp (pure-tls::ml-dsa-poly-mul-schoolbook a b)
                  (pure-tls::ml-dsa-poly-mul-ntt a b))
          "NTT and schoolbook products must be identical (trial ~D)" trial)))
  ;; Edge cases the pseudo-random inputs above will not hit.
  (let ((zero (pure-tls::make-ml-dsa-poly))
        (one (pure-tls::make-ml-dsa-poly))
        (maxp (pure-tls::make-ml-dsa-poly)))
    (setf (aref one 0) 1)
    (dotimes (i 256) (setf (aref maxp i) (1- pure-tls::+ml-dsa-q+)))
    (is (equalp (pure-tls::ml-dsa-poly-mul-schoolbook zero maxp)
                (pure-tls::ml-dsa-poly-mul-ntt zero maxp))
        "zero polynomial")
    (is (equalp (pure-tls::ml-dsa-poly-mul-schoolbook one maxp)
                (pure-tls::ml-dsa-poly-mul-ntt one maxp))
        "multiplicative identity")
    (is (equalp (pure-tls::ml-dsa-poly-mul-schoolbook maxp maxp)
                (pure-tls::ml-dsa-poly-mul-ntt maxp maxp))
        "all coefficients at q-1")))

(test ml-dsa-ntt-roundtrips
  "Forward NTT followed by inverse NTT must be the identity."
  (let ((a (pure-tls::make-ml-dsa-poly))
        (original (pure-tls::make-ml-dsa-poly)))
    (dotimes (i 256)
      (setf (aref a i) (mod (* (+ i 1) 7919) pure-tls::+ml-dsa-q+)))
    (replace original a)
    (pure-tls::ml-dsa-ntt! a)
    (is (not (equalp original a)) "NTT must actually transform the input")
    (pure-tls::ml-dsa-intt! a)
    (is (equalp original a) "iNTT(NTT(a)) must equal a")))

(test ml-dsa-hint-decoding-is-canonical
  "decode-hints must enforce all three FIPS 204 Algorithm 15 checks.

   Omitting any of them makes the hint encoding non-canonical: one hint set
   then has many valid byte representations, all of which verify (signature
   malleability).  Only the omega bound was security-critical and it was always
   present; these two were not."
  (let* ((omega pure-tls::+ml-dsa-65-omega+)
         (k pure-tls::+ml-dsa-65-k+)
         (size (+ omega k)))
    (labels ((hints (indices counts &optional (tail-byte 0))
               ;; omega index slots followed by k per-polynomial counts.
               (let ((buf (make-array size :element-type '(unsigned-byte 8)
                                           :initial-element tail-byte)))
                 (loop for idx in indices for j from 0
                       do (setf (aref buf j) idx))
                 (loop for c in counts for i from 0
                       do (setf (aref buf (+ omega i)) c))
                 buf)))
      ;; Baseline: strictly increasing indices, zero tail -> accepted.
      (is-true (pure-tls::decode-hints
                (hints '(3 7 11) (list 3 3 3 3 3 3)) 0)
               "A well-formed hint encoding must decode")
      ;; Step 8: indices must be STRICTLY increasing within a polynomial.
      (is-false (pure-tls::decode-hints
                 (hints '(7 3 11) (list 3 3 3 3 3 3)) 0)
                "Out-of-order hint indices must be rejected")
      (is-false (pure-tls::decode-hints
                 (hints '(3 3 11) (list 3 3 3 3 3 3)) 0)
                "Duplicate hint indices must be rejected")
      ;; Step 10: unused index slots must be zero.
      (is-false (pure-tls::decode-hints
                 (hints '(3 7 11) (list 3 3 3 3 3 3) #xAA) 0)
                "Non-zero bytes in the unused hint tail must be rejected")
      ;; Step 6 (pre-existing): counts non-decreasing and bounded by omega.
      (is-false (pure-tls::decode-hints
                 (hints '(3 7 11) (list 3 2 3 3 3 3)) 0)
                "Decreasing counts must be rejected")
      (is-false (pure-tls::decode-hints
                 (hints '(3 7 11) (list 3 3 3 3 3 (1+ omega))) 0)
                "A count above omega must be rejected"))))

(test ml-dsa-poly-add-sub
  "Test ML-DSA polynomial addition and subtraction"
  (let ((a (pure-tls::make-ml-dsa-poly))
        (b (pure-tls::make-ml-dsa-poly)))
    ;; Set values
    (dotimes (i 256)
      (setf (aref a i) (mod (* i 13) pure-tls::+ml-dsa-q+))
      (setf (aref b i) (mod (* i 7) pure-tls::+ml-dsa-q+)))
    ;; Copy a to compare later
    (let ((a-orig (copy-seq a)))
      ;; Test (a + b) - b = a
      (let* ((sum (pure-tls::ml-dsa-poly-add a b))
             (diff (pure-tls::ml-dsa-poly-sub sum b)))
        ;; Reduce to canonical form for comparison
        (dotimes (i 256)
          (setf (aref diff i) (mod (aref diff i) pure-tls::+ml-dsa-q+)))
        (is (every #'= a-orig diff)
            "(a + b) - b should equal a")))))

(test ml-dsa-mod-q-signed
  "Test ML-DSA signed modular reduction"
  ;; Test that mod-q-signed produces values in (-(q-1)/2, (q-1)/2]
  ;; Per FIPS 204, this maps [0, q) to (-(q-1)/2, (q-1)/2]
  (let ((half-q (floor pure-tls::+ml-dsa-q+ 2)))
    ;; Test small positive
    (is (= (pure-tls::ml-dsa-mod-q-signed 100) 100)
        "Small positive should remain unchanged")
    ;; Test value just under q/2
    (is (= (pure-tls::ml-dsa-mod-q-signed (1- half-q)) (1- half-q))
        "Value just under q/2 should remain positive")
    ;; Test value at q/2 (boundary - stays positive)
    (is (= (pure-tls::ml-dsa-mod-q-signed half-q) half-q)
        "Value at q/2 should remain positive")
    ;; Test value just over q/2 (should become negative)
    (is (< (pure-tls::ml-dsa-mod-q-signed (1+ half-q)) 0)
        "Value over q/2 should become negative")))

;;;; ML-DSA Constants Tests

(test ml-dsa-65-constants
  "Test ML-DSA-65 parameter constants are correct"
  ;; FIPS 204 Table 1 parameters for ML-DSA-65
  (is (= pure-tls::+ml-dsa-q+ 8380417)
      "ML-DSA modulus q should be 8380417")
  (is (= pure-tls::+ml-dsa-65-k+ 6)
      "ML-DSA-65 k should be 6")
  (is (= pure-tls::+ml-dsa-65-l+ 5)
      "ML-DSA-65 l should be 5")
  (is (= pure-tls::+ml-dsa-65-eta+ 4)
      "ML-DSA-65 eta should be 4")
  (is (= pure-tls::+ml-dsa-65-tau+ 49)
      "ML-DSA-65 tau should be 49")
  (is (= pure-tls::+ml-dsa-65-beta+ 196)
      "ML-DSA-65 beta should be tau*eta = 196")
  (is (= pure-tls::+ml-dsa-65-gamma1+ (ash 1 19))
      "ML-DSA-65 gamma1 should be 2^19")
  (is (= pure-tls::+ml-dsa-65-gamma2+ (floor (1- pure-tls::+ml-dsa-q+) 32))
      "ML-DSA-65 gamma2 should be (q-1)/32")
  (is (= pure-tls::+ml-dsa-65-omega+ 55)
      "ML-DSA-65 omega should be 55")
  (is (= pure-tls::+ml-dsa-65-d+ 13)
      "ML-DSA-65 d should be 13"))

;;;; ML-DSA TLS Integration Tests

(test ml-dsa-65-signature-algorithm-constant
  "Test ML-DSA-65 TLS signature algorithm constant"
  (is (= pure-tls::+sig-mldsa65+ #x0905)
      "ML-DSA-65 signature algorithm should be 0x0905"))

(test ml-dsa-65-in-supported-algorithms
  "Test ML-DSA-65 is in supported signature algorithms"
  (is (member pure-tls::+sig-mldsa65+ (pure-tls::supported-signature-algorithms-tls13))
      "ML-DSA-65 should be in supported signature algorithms list"))

(test ml-dsa-44-and-87-tls-integration
  "ML-DSA-44 and ML-DSA-87 are advertised, selected for their raw secret
keys, and accepted by certificate signature verification."
  (dolist (alg (list pure-tls::+sig-mldsa44+ pure-tls::+sig-mldsa65+ pure-tls::+sig-mldsa87+))
    (is (member alg (pure-tls::supported-signature-algorithms-tls13))))
  (let ((seed (make-array 32 :element-type '(unsigned-byte 8) :initial-element 3))
        (tbs (pure-tls::string-to-octets "not really a TBSCertificate")))
    (loop for (keygen sign alg code) in
          (list (list #'pure-tls::ml-dsa-44-keygen #'pure-tls::ml-dsa-44-sign
                      :mldsa44 pure-tls::+sig-mldsa44+)
                (list #'pure-tls::ml-dsa-87-keygen #'pure-tls::ml-dsa-87-sign
                      :mldsa87 pure-tls::+sig-mldsa87+))
          do (multiple-value-bind (pk sk) (funcall keygen seed)
               (is (equal (pure-tls::signature-algorithms-for-private-key sk)
                          (list code)))
               (let ((cert (pure-tls::make-x509-certificate
                            :tbs-raw tbs :signature (funcall sign sk tbs)
                            :signature-algorithm alg))
                     (issuer (pure-tls::make-x509-certificate
                              :subject-public-key-info (list :algorithm alg :public-key pk)))
                     (wrong-issuer (pure-tls::make-x509-certificate
                                    :subject-public-key-info (list :algorithm :mldsa65
                                                                   :public-key pk))))
                 (is-true (pure-tls::verify-certificate-signature cert issuer))
                 (is-false (pure-tls::verify-certificate-signature cert wrong-issuer)
                           "An issuer key of another parameter set must not verify"))))))

;;;; Test Runner

(defun run-ml-dsa-tests ()
  "Run all ML-DSA tests."
  (run! 'ml-dsa-tests))
