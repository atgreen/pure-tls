;;; ml-dsa.lisp --- ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204)
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; Implements ML-DSA (Module-Lattice-Based Digital Signature Algorithm) for
;;; all three FIPS 204 parameter sets: key generation, signing and
;;; verification, through both the internal interface (FIPS 204 Algorithms
;;; 6-8) and the external "pure" interface (Algorithms 2-3), which prefixes
;;; the message with a domain separator and an application context string.
;;;
;;; TLS (draft-ietf-tls-mldsa) and X.509 (RFC 9881) both use the external
;;; interface with an EMPTY context, which is what the ML-DSA-NN-SIGN and
;;; ML-DSA-NN-VERIFY wrappers do.
;;;
;;; Conformance is checked against the NIST ACVP known-answer vectors for
;;; keyGen, sigGen and sigVer (test/ml-dsa-tests.lisp).  An earlier version
;;; of this file implemented ML-DSA-65 only and was self-consistent but not
;;; interoperable: it treated ExpandA's output as coefficients rather than NTT
;;; values, packed z off by one, omitted the external-interface prefix, and
;;; derived keys and masks with non-standard samplers.
;;;
;;; References:
;;; - FIPS 204: Module-Lattice-Based Digital Signature Standard
;;; - draft-ietf-tls-mldsa: Use of ML-DSA in TLS 1.3
;;; - RFC 9881: ML-DSA in the Internet X.509 PKI

(in-package #:pure-tls)

;;;; =========================================================================
;;;; Shared Parameters (FIPS 204)
;;;; =========================================================================

;; ML-DSA uses a different modulus than ML-KEM!
;; ML-DSA: q = 2^23 - 2^13 + 1 = 8380417
;; ML-KEM: q = 3329
;; Both use n = 256

(defconstant +ml-dsa-q+ 8380417
  "ML-DSA modulus: 2^23 - 2^13 + 1 = 8380417.")

(defconstant +ml-dsa-n+ 256
  "Polynomial degree (same as ML-KEM).")

(defconstant +ml-dsa-d+ 13
  "Dropped bits from t for public key compression (all parameter sets).")

;;;; =========================================================================
;;;; ML-DSA-65 Parameters (FIPS 204, Table 1)
;;;; =========================================================================
;;;;
;;;; Kept as named constants because existing tests and callers refer to
;;;; them; the algorithms below read parameters from an ML-DSA-PARAMS
;;;; structure instead.

(defconstant +ml-dsa-65-k+ 6
  "Number of rows in matrix A (module rank).")

(defconstant +ml-dsa-65-l+ 5
  "Number of columns in matrix A.")

(defconstant +ml-dsa-65-eta+ 4
  "Maximum coefficient magnitude for secret key polynomials s1, s2.")

(defconstant +ml-dsa-65-tau+ 49
  "Number of ±1 coefficients in the challenge polynomial c.")

(defconstant +ml-dsa-65-beta+ 196
  "Bound for checking z coefficients: tau * eta = 49 * 4.")

(defconstant +ml-dsa-65-gamma1+ (ash 1 19)
  "Range for mask polynomial y: 2^19 = 524288.")

(defconstant +ml-dsa-65-gamma2+ (floor (1- +ml-dsa-q+) 32)
  "Low-order rounding range: (q-1)/32 = 261888.")

(defconstant +ml-dsa-65-omega+ 55
  "Maximum number of 1s in hint polynomial h.")

(defconstant +ml-dsa-65-d+ +ml-dsa-d+
  "Dropped bits from t for public key compression.")

(defconstant +ml-dsa-65-pk-size+ 1952
  "Public key size: 32 + 320*k = 1952 bytes.")

(defconstant +ml-dsa-65-sk-size+ 4032
  "Secret key size in bytes.")

(defconstant +ml-dsa-65-sig-size+ 3309
  "Signature size in bytes.")

(defconstant +ml-dsa-65-ctilde-bytes+ 48
  "Size of c_tilde (commitment hash) in bytes: lambda/4 = 192/4 = 48.")

;;;; =========================================================================
;;;; Parameter Sets
;;;; =========================================================================

(defstruct (ml-dsa-params (:constructor %make-ml-dsa-params))
  "One FIPS 204 parameter set (Table 1) plus the encoding sizes it implies
(Table 2).  Construct with MAKE-ML-DSA-PARAMS, which derives the sizes."
  (name nil :type keyword)
  (k 0 :type fixnum)            ; rows of A
  (l 0 :type fixnum)            ; columns of A
  (eta 0 :type fixnum)          ; secret coefficient bound
  (tau 0 :type fixnum)          ; nonzero coefficients of c
  (beta 0 :type fixnum)         ; tau * eta
  (gamma1 0 :type fixnum)       ; mask range
  (gamma2 0 :type fixnum)       ; low-order rounding range
  (omega 0 :type fixnum)        ; maximum hint weight
  (ctilde-bytes 0 :type fixnum) ; lambda/4
  ;; Derived
  (eta-bits 0 :type fixnum)     ; bitlen(2*eta)
  (z-bits 0 :type fixnum)       ; 1 + bitlen(gamma1 - 1)
  (w1-bits 0 :type fixnum)      ; bitlen((q-1)/(2*gamma2) - 1)
  (pk-size 0 :type fixnum)
  (sk-size 0 :type fixnum)
  (sig-size 0 :type fixnum))

(defun make-ml-dsa-params (&key name k l eta tau gamma1 gamma2 omega lambda)
  (let* ((eta-bits (integer-length (* 2 eta)))
         (z-bits (1+ (integer-length (1- gamma1))))
         (w1-bits (integer-length (1- (floor (1- +ml-dsa-q+) (* 2 gamma2)))))
         (ctilde-bytes (floor lambda 4)))
    (%make-ml-dsa-params
     :name name :k k :l l :eta eta :tau tau :beta (* tau eta)
     :gamma1 gamma1 :gamma2 gamma2 :omega omega :ctilde-bytes ctilde-bytes
     :eta-bits eta-bits :z-bits z-bits :w1-bits w1-bits
     :pk-size (+ 32 (* 320 k))
     :sk-size (+ 128 (* 32 (+ (* (+ k l) eta-bits) (* +ml-dsa-d+ k))))
     :sig-size (+ ctilde-bytes (* l 32 z-bits) omega k))))

(defparameter *ml-dsa-44*
  (make-ml-dsa-params :name :ml-dsa-44 :k 4 :l 4 :eta 2 :tau 39
                      :gamma1 (ash 1 17) :gamma2 (floor (1- +ml-dsa-q+) 88)
                      :omega 80 :lambda 128)
  "ML-DSA-44: NIST security category 2.  pk 1312, sk 2560, sig 2420 bytes.")

(defparameter *ml-dsa-65*
  (make-ml-dsa-params :name :ml-dsa-65 :k 6 :l 5 :eta 4 :tau 49
                      :gamma1 (ash 1 19) :gamma2 (floor (1- +ml-dsa-q+) 32)
                      :omega 55 :lambda 192)
  "ML-DSA-65: NIST security category 3.  pk 1952, sk 4032, sig 3309 bytes.")

(defparameter *ml-dsa-87*
  (make-ml-dsa-params :name :ml-dsa-87 :k 8 :l 7 :eta 2 :tau 60
                      :gamma1 (ash 1 19) :gamma2 (floor (1- +ml-dsa-q+) 32)
                      :omega 75 :lambda 256)
  "ML-DSA-87: NIST security category 5.  pk 2592, sk 4896, sig 4627 bytes.")

;;;; =========================================================================
;;;; ML-DSA Polynomial Type and Basic Operations
;;;; =========================================================================

(deftype ml-dsa-poly ()
  "Polynomial with n=256 coefficients modulo ML-DSA q."
  '(simple-array (unsigned-byte 32) (256)))

(defun make-ml-dsa-poly ()
  "Create a new zero polynomial for ML-DSA."
  (make-array 256 :element-type '(unsigned-byte 32) :initial-element 0))

(defun ml-dsa-poly ()
  "Create a new zero polynomial for ML-DSA."
  (make-ml-dsa-poly))

(defun ml-dsa-poly-vector (len)
  "Create a vector of LEN zero polynomials."
  (let ((v (make-array len)))
    (dotimes (i len v)
      (setf (aref v i) (ml-dsa-poly)))))

(defun ml-dsa-poly-copy (poly)
  "Create a copy of polynomial POLY."
  (let ((result (make-ml-dsa-poly)))
    (replace result poly)))

(defun ml-dsa-poly-add (a b)
  "Add two ML-DSA polynomials."
  (let ((result (make-ml-dsa-poly)))
    (dotimes (i 256 result)
      (setf (aref result i) (mod (+ (aref a i) (aref b i)) +ml-dsa-q+)))))

(defun ml-dsa-poly-add! (a b)
  "Add polynomial B to polynomial A, modifying A in place."
  (dotimes (i 256 a)
    (setf (aref a i) (mod (+ (aref a i) (aref b i)) +ml-dsa-q+))))

(defun ml-dsa-poly-sub (a b)
  "Subtract polynomial B from A."
  (let ((result (make-ml-dsa-poly)))
    (dotimes (i 256 result)
      (setf (aref result i) (mod (- (aref a i) (aref b i)) +ml-dsa-q+)))))

;;;; =========================================================================
;;;; Number-Theoretic Transform (FIPS 204 Section 7.5)
;;;; =========================================================================
;;;;
;;;; Multiplication in Z_q[x]/(x^256+1) is done through the NTT rather than
;;;; schoolbook convolution.  Schoolbook is O(n^2): 65536 modular
;;;; multiply-accumulates per polynomial product.  The NTT is O(n log n).
;;;;
;;;; q = 8380417 = 2^23 - 2^13 + 1 admits a primitive 512th root of unity, so
;;;; the transform splits completely and pointwise multiplication in the NTT
;;;; domain is a plain coefficient-wise product (unlike ML-KEM, which needs
;;;; 2x2 base cases).  Plain modular arithmetic is used rather than Montgomery
;;;; form: every intermediate (q-1)^2 < 2^46 fits a 64-bit fixnum.
;;;;
;;;; This transform is bit-for-bit the one FIPS 204 Algorithm 41 defines, which
;;;; matters: ExpandA samples the matrix A directly in this NTT domain, so A
;;;; is never converted and must be multiplied pointwise against NTT(y).
;;;;
;;;; ML-DSA-POLY-MUL-SCHOOLBOOK is retained as the reference implementation;
;;;; test/ml-dsa-tests.lisp asserts it agrees with ML-DSA-POLY-MUL-NTT.

(defconstant +ml-dsa-root+ 1753
  "Primitive 512th root of unity mod q = 8380417 (FIPS 204).")

(defun ml-dsa-bit-reverse-8 (x)
  "Reverse the low 8 bits of X."
  (declare (type (unsigned-byte 8) x))
  (let ((result 0))
    (dotimes (i 8 result)
      (setf result (logior (ash result 1) (logand (ash x (- i)) 1))))))

(defparameter *ml-dsa-zetas*
  (let ((zetas (make-array 256 :element-type '(unsigned-byte 32))))
    (dotimes (i 256 zetas)
      (setf (aref zetas i)
            (expt-mod +ml-dsa-root+ (ml-dsa-bit-reverse-8 i) +ml-dsa-q+))))
  "zetas[i] = root^BitRev8(i) mod q, computed at load time.")

(defun ml-dsa-ntt! (a)
  "Forward NTT, in place.  A holds 256 coefficients in [0, q)."
  (declare (type (simple-array (unsigned-byte 32) (256)) a)
           (optimize (speed 3) (safety 1)))
  (let ((k 0))
    (declare (type fixnum k))
    (do ((len 128 (ash len -1)))
        ((< len 1) a)
      (declare (type fixnum len))
      (do ((start 0 (+ start len len)))
          ((>= start 256))
        (declare (type fixnum start))
        (incf k)
        (let ((zeta (aref *ml-dsa-zetas* k)))
          (loop for j fixnum from start below (+ start len)
                do (let ((tmp (mod (* zeta (aref a (+ j len))) +ml-dsa-q+)))
                     (setf (aref a (+ j len))
                           (mod (- (aref a j) tmp) +ml-dsa-q+))
                     (setf (aref a j)
                           (mod (+ (aref a j) tmp) +ml-dsa-q+)))))))))

(defun ml-dsa-intt! (a)
  "Inverse NTT, in place, including the final n^-1 scaling."
  (declare (type (simple-array (unsigned-byte 32) (256)) a)
           (optimize (speed 3) (safety 1)))
  (let ((k 256))
    (declare (type fixnum k))
    (do ((len 1 (ash len 1)))
        ((>= len 256))
      (declare (type fixnum len))
      (do ((start 0 (+ start len len)))
          ((>= start 256))
        (declare (type fixnum start))
        (decf k)
        (let ((zeta (mod (- (aref *ml-dsa-zetas* k)) +ml-dsa-q+)))
          (loop for j fixnum from start below (+ start len)
                do (let ((tmp (aref a j)))
                     (setf (aref a j)
                           (mod (+ tmp (aref a (+ j len))) +ml-dsa-q+))
                     (setf (aref a (+ j len))
                           (mod (* zeta (mod (- tmp (aref a (+ j len))) +ml-dsa-q+))
                                +ml-dsa-q+)))))))
    ;; Scale by n^-1 mod q.  q is prime, so n^-1 = n^(q-2) by Fermat.
    (let ((n-inv (expt-mod 256 (- +ml-dsa-q+ 2) +ml-dsa-q+)))
      (dotimes (i 256 a)
        (setf (aref a i) (mod (* n-inv (aref a i)) +ml-dsa-q+))))))

(defun ml-dsa-ntt (poly)
  "Return NTT(POLY) as a fresh polynomial; POLY is not modified."
  (ml-dsa-ntt! (ml-dsa-poly-copy poly)))

(defun ml-dsa-ntt-vector (v)
  "Return a fresh vector holding the NTT of each polynomial in V."
  (map 'vector #'ml-dsa-ntt v))

(defun ml-dsa-pointwise (a b)
  "Pointwise product of two NTT-domain polynomials, as a fresh polynomial."
  (declare (type (simple-array (unsigned-byte 32) (256)) a b)
           (optimize (speed 3) (safety 1)))
  (let ((r (make-ml-dsa-poly)))
    (declare (type (simple-array (unsigned-byte 32) (256)) r))
    (dotimes (i 256 r)
      (setf (aref r i) (mod (* (aref a i) (aref b i)) +ml-dsa-q+)))))

(defun ml-dsa-poly-mul-ntt (a b)
  "Multiply two ML-DSA polynomials (ordinary domain) in Z_q[x]/(x^256+1) via
the NTT.  Produces exactly the same result as ML-DSA-POLY-MUL-SCHOOLBOOK."
  (ml-dsa-intt! (ml-dsa-pointwise (ml-dsa-ntt a) (ml-dsa-ntt b))))

(defun ml-dsa-poly-mul-schoolbook (a b)
  "Multiply two ML-DSA polynomials using schoolbook method in Z_q[x]/(x^256+1).
   O(n^2).  Retained as the REFERENCE implementation for the NTT."
  (let ((result (make-ml-dsa-poly)))
    (dotimes (i 256)
      (dotimes (j 256)
        (let* ((k (mod (+ i j) 256))
               (prod (mod (* (aref a i) (aref b j)) +ml-dsa-q+)))
          (if (>= (+ i j) 256)
              ;; Reduce by x^256 = -1
              (setf (aref result k) (mod (- (aref result k) prod) +ml-dsa-q+))
              (setf (aref result k) (mod (+ (aref result k) prod) +ml-dsa-q+))))))
    result))

(defun ml-dsa-matrix-ntt-mul (a-hat v-hat k l)
  "A-hat o v-hat in the NTT domain: K x L matrix A-HAT times L-vector V-HAT.
Returns a K-vector of NTT-domain polynomials."
  (let ((result (ml-dsa-poly-vector k)))
    (dotimes (i k result)
      (let ((acc (aref result i)))
        (declare (type (simple-array (unsigned-byte 32) (256)) acc))
        (dotimes (j l)
          (let ((a (aref a-hat i j))
                (v (aref v-hat j)))
            (declare (type (simple-array (unsigned-byte 32) (256)) a v))
            (dotimes (n 256)
              (setf (aref acc n)
                    (mod (+ (aref acc n) (* (aref a n) (aref v n))) +ml-dsa-q+)))))))))

;;;; =========================================================================
;;;; Modular Arithmetic Extensions for ML-DSA
;;;; =========================================================================

(defun mod-pm (x q)
  "Reduce X modulo Q to centered representation in [-(q-1)/2, (q-1)/2]
(for even Q, (-Q/2, Q/2])."
  (declare (type fixnum x q)
           (optimize (speed 3) (safety 1)))
  (let ((r (mod x q)))
    (declare (type fixnum r))
    (if (> r (ash q -1))
        (- r q)
        r)))

(defun ml-dsa-mod-q (x)
  "Reduce X modulo ML-DSA q=8380417."
  (mod x +ml-dsa-q+))

(defun ml-dsa-mod-q-signed (x)
  "Reduce X modulo ML-DSA q=8380417 to centered representation."
  (mod-pm x +ml-dsa-q+))

(defun ml-dsa-vector-inf-norm-at-least-p (v bound)
  "True if some coefficient of polynomial vector V has centered absolute
value >= BOUND."
  (loop for p across v
        thereis (loop for c across p
                      thereis (>= (abs (ml-dsa-mod-q-signed c)) bound))))

;;;; =========================================================================
;;;; Power2Round, Decompose and Hints (FIPS 204, Section 7.4)
;;;; =========================================================================

(defun power2round (r)
  "Decompose R into (r1, r0) where r = r1 * 2^d + r0.  FIPS 204 Algorithm 35.
   Returns (values r1 r0) with r0 in (-2^(d-1), 2^(d-1)]."
  (declare (type integer r))
  (let* ((r+ (mod r +ml-dsa-q+))
         (r0 (mod-pm r+ (ash 1 +ml-dsa-d+)))
         (r1 (ash (- r+ r0) (- +ml-dsa-d+))))
    (values r1 r0)))

(defun decompose (r gamma2)
  "Decompose R into (r1, r0) with r = r1 * 2*GAMMA2 + r0.
   FIPS 204 Algorithm 36.  Returns (values r1 r0), r0 in (-gamma2, gamma2]."
  (declare (type fixnum r gamma2)
           (optimize (speed 3) (safety 1)))
  (let* ((r+ (mod r +ml-dsa-q+))
         (two-gamma2 (* 2 gamma2))
         (r0 (mod-pm r+ two-gamma2)))
    (declare (type fixnum r+ two-gamma2 r0))
    (if (= (- r+ r0) (1- +ml-dsa-q+))
        (values 0 (1- r0))
        (values (floor (- r+ r0) two-gamma2) r0))))

(defun highbits (r gamma2)
  "FIPS 204 Algorithm 37."
  (values (decompose r gamma2)))

(defun lowbits (r gamma2)
  "FIPS 204 Algorithm 38."
  (nth-value 1 (decompose r gamma2)))

(defun make-hint (z r gamma2)
  "FIPS 204 Algorithm 39: 1 if adding Z to R changes the high bits."
  (if (= (highbits r gamma2) (highbits (+ r z) gamma2)) 0 1))

(defun use-hint (h r gamma2)
  "FIPS 204 Algorithm 40: recover the high bits of R corrected by hint H."
  (declare (type fixnum h r gamma2)
           (optimize (speed 3) (safety 1)))
  (let ((m (floor (1- +ml-dsa-q+) (* 2 gamma2))))
    (multiple-value-bind (r1 r0) (decompose r gamma2)
      (declare (type fixnum r1 r0))
      (cond
        ((zerop h) r1)
        ((> r0 0) (mod (1+ r1) m))
        (t (mod (1- r1) m))))))

;;;; =========================================================================
;;;; Bit Packing (FIPS 204, Section 7.1)
;;;; =========================================================================
;;;;
;;;; Coefficients are packed little-endian, BITS bits each, 256 per polynomial,
;;;; so a packed polynomial is 32*BITS bytes.  With an offset B, the packed
;;;; value is B - c for the centered coefficient c (BitPack, Algorithm 17);
;;;; without, the coefficient itself (SimpleBitPack, Algorithm 16).

(defun ml-dsa-pack-poly (poly bits &optional b (out nil) (offset 0))
  "Pack POLY into 32*BITS bytes.  When B is non-NIL, pack B - centered(c)."
  (declare (type ml-dsa-poly poly)
           (type (integer 1 23) bits)
           (type fixnum offset))
  (let ((out (or out (make-octet-vector (* 32 bits))))
        (acc 0)
        (acc-bits 0)
        (pos offset))
    (declare (type fixnum acc acc-bits pos))
    (dotimes (i 256 out)
      (let ((v (if b
                   (- b (ml-dsa-mod-q-signed (aref poly i)))
                   (aref poly i))))
        (setf acc (logior acc (ash v acc-bits)))
        (incf acc-bits bits)
        (loop while (>= acc-bits 8)
              do (setf (aref out pos) (logand acc #xff))
                 (incf pos)
                 (setf acc (ash acc -8))
                 (decf acc-bits 8))))))

(defun ml-dsa-unpack-poly (data offset bits &optional b)
  "Unpack a polynomial of BITS-bit values from DATA at byte OFFSET.  When B is
non-NIL, each coefficient is (B - value) mod q (BitUnpack, Algorithm 19);
otherwise the value itself (SimpleBitUnpack, Algorithm 18)."
  (declare (type (simple-array (unsigned-byte 8) (*)) data)
           (type fixnum offset)
           (type (integer 1 23) bits))
  (let ((poly (make-ml-dsa-poly))
        (mask (1- (ash 1 bits)))
        (acc 0)
        (acc-bits 0)
        (pos offset))
    (declare (type fixnum acc acc-bits pos mask))
    (dotimes (i 256 poly)
      (loop while (< acc-bits bits)
            do (setf acc (logior acc (ash (aref data pos) acc-bits)))
               (incf pos)
               (incf acc-bits 8))
      (let ((v (logand acc mask)))
        (setf acc (ash acc (- bits)))
        (decf acc-bits bits)
        (setf (aref poly i)
              (if b (mod (- b v) +ml-dsa-q+) v))))))

(defun encode-hints (h params)
  "HintBitPack (FIPS 204 Algorithm 20): omega index bytes then k counts."
  (let* ((omega (ml-dsa-params-omega params))
         (k (ml-dsa-params-k params))
         (result (make-octet-vector (+ omega k)))
         (idx 0))
    (dotimes (i k result)
      (dotimes (j 256)
        (when (= (aref (aref h i) j) 1)
          (setf (aref result idx) j)
          (incf idx)))
      (setf (aref result (+ omega i)) idx))))

(defun decode-hints (data offset &optional (params *ml-dsa-65*))
  "HintBitUnpack (FIPS 204 Algorithm 21).
   Returns hint vector h (k arrays of 256 elements each) or NIL if invalid."
  (let* ((omega (ml-dsa-params-omega params))
         (k (ml-dsa-params-k params))
         (h (make-array k))
         (prev-count 0))
    (dotimes (i k)
      (setf (aref h i) (make-array 256 :initial-element 0)))
    ;; Enforce all three Algorithm 21 validity checks.  Omitting any of them
    ;; makes the encoding non-canonical: one hint set then has many valid byte
    ;; representations (indices permuted, arbitrary bytes in the unused tail),
    ;; all of which verify.  FIPS 204 requires these for strong unforgeability.
    (dotimes (i k)
      (let ((count (aref data (+ offset omega i))))
        ;; Counts monotonically non-decreasing and bounded by omega.
        (when (or (< count prev-count) (> count omega))
          (return-from decode-hints nil))
        ;; Indices strictly increasing WITHIN each polynomial's run.
        (let ((prev-pos -1))
          (loop for j from prev-count below count
                for pos = (aref data (+ offset j))
                do (when (<= pos prev-pos)
                     (return-from decode-hints nil))
                   (setf prev-pos pos)
                   (setf (aref (aref h i) pos) 1)))
        (setf prev-count count)))
    ;; Every unused index slot must be zero.
    (loop for j from prev-count below omega
          do (unless (zerop (aref data (+ offset j)))
               (return-from decode-hints nil)))
    h))

;;;; =========================================================================
;;;; Hashing and Sampling (FIPS 204, Sections 3.7 and 7.3)
;;;; =========================================================================

(defun ml-dsa-concat (&rest parts)
  "Concatenate octet vectors."
  (let ((out (make-octet-vector (reduce #'+ parts :key #'length)))
        (pos 0))
    (dolist (p parts out)
      (replace out p :start1 pos)
      (incf pos (length p)))))

(defun ml-dsa-shake256 (length &rest parts)
  "H(parts, LENGTH): SHAKE256 over the concatenation of PARTS."
  (let ((xof (ironclad:make-digest :shake256 :output-length length)))
    (dolist (p parts)
      (ironclad:update-digest xof p))
    (ironclad:produce-digest xof)))

(defun make-ml-dsa-xof-reader (digest seed initial-length)
  "Return a closure yielding successive bytes of DIGEST (:shake128 or
:shake256) applied to SEED, for rejection sampling of unbounded length.
When the buffered output runs out, the XOF is re-run at double the length
and reading resumes at the same position: an extendable-output function's
longer output has the shorter output as its prefix."
  (let* ((len initial-length)
         (buf (ml-dsa-xof-output digest seed len))
         (pos 0))
    (lambda ()
      (when (>= pos len)
        (setf len (* 2 len)
              buf (ml-dsa-xof-output digest seed len)))
      (prog1 (aref buf pos) (incf pos)))))

(defun ml-dsa-xof-output (digest seed length)
  (let ((xof (ironclad:make-digest digest :output-length length)))
    (ironclad:update-digest xof seed)
    (ironclad:produce-digest xof)))

(defun sample-in-ball (seed tau)
  "SampleInBall (FIPS 204 Algorithm 29): a polynomial with exactly TAU
coefficients in {-1, 1}, derived from the full commitment hash SEED."
  (let* ((c (ml-dsa-poly))
         (next (make-ml-dsa-xof-reader :shake256 seed 272))
         (signs 0))
    ;; First 8 bytes give the sign bits, little-endian.
    (dotimes (i 8)
      (setf signs (logior signs (ash (funcall next) (* 8 i)))))
    (loop for i from (- 256 tau) below 256
          for j = (loop for byte = (funcall next)
                        when (<= byte i) return byte)
          do (setf (aref c i) (aref c j))
             (setf (aref c j)
                   (if (logbitp 0 signs) (1- +ml-dsa-q+) 1))
             (setf signs (ash signs -1)))
    c))

(defun ml-dsa-rej-ntt-poly (seed)
  "RejNTTPoly (FIPS 204 Algorithm 30): a uniform polynomial in the NTT domain
from SHAKE128(SEED), 3 bytes per candidate, rejecting values >= q."
  (let ((poly (make-ml-dsa-poly))
        (next (make-ml-dsa-xof-reader :shake128 seed 840))
        (j 0))
    (loop while (< j 256)
          do (let* ((b0 (funcall next))
                    (b1 (funcall next))
                    (b2 (logand (funcall next) #x7f))
                    (coeff (logior b0 (ash b1 8) (ash b2 16))))
               (when (< coeff +ml-dsa-q+)
                 (setf (aref poly j) coeff)
                 (incf j))))
    poly))

(defun ml-dsa-rej-bounded-poly (seed eta)
  "RejBoundedPoly (FIPS 204 Algorithm 31): a polynomial with coefficients in
[-ETA, ETA] from SHAKE256(SEED), two half-byte candidates per byte."
  (let ((poly (make-ml-dsa-poly))
        (next (make-ml-dsa-xof-reader :shake256 seed 272))
        (j 0))
    (flet ((coeff-from-half-byte (b)
             ;; Algorithm 15
             (cond ((and (= eta 2) (< b 15)) (- 2 (mod b 5)))
                   ((and (= eta 4) (< b 9)) (- 4 b))
                   (t nil))))
      (loop while (< j 256)
            do (let* ((z (funcall next))
                      (z0 (coeff-from-half-byte (logand z 15)))
                      (z1 (coeff-from-half-byte (ash z -4))))
                 (when z0
                   (setf (aref poly j) (mod z0 +ml-dsa-q+))
                   (incf j))
                 (when (and z1 (< j 256))
                   (setf (aref poly j) (mod z1 +ml-dsa-q+))
                   (incf j)))))
    poly))

(defun expand-a (rho params)
  "ExpandA (FIPS 204 Algorithm 32): the k x l matrix A-hat, IN THE NTT DOMAIN.
Entry (r, s) is RejNTTPoly(rho || s || r)."
  (let* ((k (ml-dsa-params-k params))
         (l (ml-dsa-params-l params))
         (a (make-array (list k l))))
    (dotimes (r k a)
      (dotimes (s l)
        (let ((seed (make-octet-vector 34)))
          (replace seed rho)
          (setf (aref seed 32) s
                (aref seed 33) r)
          (setf (aref a r s) (ml-dsa-rej-ntt-poly seed)))))))

(defun expand-s (rho-prime params)
  "ExpandS (FIPS 204 Algorithm 33).  Returns (values s1 s2)."
  (let* ((k (ml-dsa-params-k params))
         (l (ml-dsa-params-l params))
         (eta (ml-dsa-params-eta params))
         (s1 (make-array l))
         (s2 (make-array k)))
    (flet ((seed (r)
             (ml-dsa-concat rho-prime (octet-vector (logand r #xff) (ash r -8)))))
      (dotimes (r l)
        (setf (aref s1 r) (ml-dsa-rej-bounded-poly (seed r) eta)))
      (dotimes (r k)
        (setf (aref s2 r) (ml-dsa-rej-bounded-poly (seed (+ r l)) eta))))
    (values s1 s2)))

(defun expand-mask (rho-pp kappa params)
  "ExpandMask (FIPS 204 Algorithm 34): the mask vector y for attempt KAPPA."
  (let* ((l (ml-dsa-params-l params))
         (bits (ml-dsa-params-z-bits params))
         (gamma1 (ml-dsa-params-gamma1 params))
         (y (make-array l)))
    (dotimes (r l y)
      (let* ((n (+ kappa r))
             (v (ml-dsa-shake256 (* 32 bits) rho-pp
                                 (octet-vector (logand n #xff) (logand (ash n -8) #xff)))))
        (setf (aref y r) (ml-dsa-unpack-poly v 0 bits gamma1))))))

(defun ml-dsa-w1-encode (w1 params)
  "w1Encode (FIPS 204 Algorithm 28)."
  (let* ((bits (ml-dsa-params-w1-bits params))
         (k (ml-dsa-params-k params))
         (out (make-octet-vector (* k 32 bits))))
    (dotimes (i k out)
      (ml-dsa-pack-poly (aref w1 i) bits nil out (* i 32 bits)))))

;;;; =========================================================================
;;;; Key and Signature Encodings (FIPS 204, Section 7.2)
;;;; =========================================================================

(defun ml-dsa-pk-encode (rho t1 params)
  (let ((pk (make-octet-vector (ml-dsa-params-pk-size params))))
    (replace pk rho)
    (dotimes (i (ml-dsa-params-k params) pk)
      (ml-dsa-pack-poly (aref t1 i) 10 nil pk (+ 32 (* i 320))))))

(defun ml-dsa-pk-decode (pk params)
  "Returns (values rho t1)."
  (let* ((k (ml-dsa-params-k params))
         (t1 (make-array k)))
    (dotimes (i k)
      (setf (aref t1 i) (ml-dsa-unpack-poly pk (+ 32 (* i 320)) 10)))
    (values (subseq pk 0 32) t1)))

(defun ml-dsa-sk-encode (rho k-seed tr s1 s2 t0 params)
  (let* ((eta (ml-dsa-params-eta params))
         (eta-bits (ml-dsa-params-eta-bits params))
         (sk (make-octet-vector (ml-dsa-params-sk-size params)))
         (pos 128))
    (replace sk rho)
    (replace sk k-seed :start1 32)
    (replace sk tr :start1 64)
    (loop for p across s1
          do (ml-dsa-pack-poly p eta-bits eta sk pos)
             (incf pos (* 32 eta-bits)))
    (loop for p across s2
          do (ml-dsa-pack-poly p eta-bits eta sk pos)
             (incf pos (* 32 eta-bits)))
    (loop for p across t0
          do (ml-dsa-pack-poly p +ml-dsa-d+ (ash 1 (1- +ml-dsa-d+)) sk pos)
             (incf pos (* 32 +ml-dsa-d+)))
    sk))

(defun ml-dsa-sk-decode (sk params)
  "Returns (values rho K tr s1 s2 t0)."
  (let* ((k (ml-dsa-params-k params))
         (l (ml-dsa-params-l params))
         (eta (ml-dsa-params-eta params))
         (eta-bits (ml-dsa-params-eta-bits params))
         (s1 (make-array l))
         (s2 (make-array k))
         (t0 (make-array k))
         (pos 128))
    (dotimes (i l)
      (setf (aref s1 i) (ml-dsa-unpack-poly sk pos eta-bits eta))
      (incf pos (* 32 eta-bits)))
    (dotimes (i k)
      (setf (aref s2 i) (ml-dsa-unpack-poly sk pos eta-bits eta))
      (incf pos (* 32 eta-bits)))
    (dotimes (i k)
      (setf (aref t0 i) (ml-dsa-unpack-poly sk pos +ml-dsa-d+ (ash 1 (1- +ml-dsa-d+))))
      (incf pos (* 32 +ml-dsa-d+)))
    (values (subseq sk 0 32) (subseq sk 32 64) (subseq sk 64 128) s1 s2 t0)))

;;;; =========================================================================
;;;; Internal Algorithms (FIPS 204, Section 6)
;;;; =========================================================================

(defun ml-dsa-keygen-internal (params xi)
  "ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6) from the 32-byte seed XI.
Returns (values public-key secret-key)."
  (let* ((k (ml-dsa-params-k params))
         (l (ml-dsa-params-l params))
         (expanded (ml-dsa-shake256 128 xi (octet-vector k l)))
         (rho (subseq expanded 0 32))
         (rho-prime (subseq expanded 32 96))
         (k-seed (subseq expanded 96 128))
         (a-hat (expand-a rho params)))
    (multiple-value-bind (s1 s2) (expand-s rho-prime params)
      ;; t = NTT^-1(A-hat o NTT(s1)) + s2
      (let* ((as1 (ml-dsa-matrix-ntt-mul a-hat (ml-dsa-ntt-vector s1) k l))
             (t1 (make-array k))
             (t0 (make-array k)))
        (dotimes (i k)
          (let ((ti (ml-dsa-poly-add! (ml-dsa-intt! (aref as1 i)) (aref s2 i)))
                (hi (make-ml-dsa-poly))
                (lo (make-ml-dsa-poly)))
            (dotimes (j 256)
              (multiple-value-bind (r1 r0) (power2round (aref ti j))
                (setf (aref hi j) r1
                      (aref lo j) (mod r0 +ml-dsa-q+))))
            (setf (aref t1 i) hi
                  (aref t0 i) lo)))
        (let* ((pk (ml-dsa-pk-encode rho t1 params))
               (tr (ml-dsa-shake256 64 pk)))
          (values pk (ml-dsa-sk-encode rho k-seed tr s1 s2 t0 params)))))))

(defun ml-dsa-sign-internal (params sk message rnd &key mu)
  "ML-DSA.Sign_internal (FIPS 204 Algorithm 7).  MESSAGE is M' (already
formatted by the caller); alternatively MU may be supplied directly.  RND is
32 bytes (all zero for the deterministic variant).  Returns the signature."
  (let ((k (ml-dsa-params-k params))
        (l (ml-dsa-params-l params))
        (gamma1 (ml-dsa-params-gamma1 params))
        (gamma2 (ml-dsa-params-gamma2 params))
        (beta (ml-dsa-params-beta params))
        (omega (ml-dsa-params-omega params))
        (ctilde-bytes (ml-dsa-params-ctilde-bytes params))
        (z-bits (ml-dsa-params-z-bits params)))
    (multiple-value-bind (rho k-seed tr s1 s2 t0) (ml-dsa-sk-decode sk params)
      (let* ((s1-hat (ml-dsa-ntt-vector s1))
             (s2-hat (ml-dsa-ntt-vector s2))
             (t0-hat (ml-dsa-ntt-vector t0))
             (a-hat (expand-a rho params))
             (mu (or mu (ml-dsa-shake256 64 tr message)))
             (rho-pp (ml-dsa-shake256 64 k-seed rnd mu)))
        (flet ((times-c (c-hat v-hat)
                 (map 'vector (lambda (p) (ml-dsa-intt! (ml-dsa-pointwise c-hat p)))
                      v-hat)))
          ;; FIPS 204 bounds nothing here; the expected number of attempts is
          ;; ~4-5.  The cap only guards against a malformed secret key.
          (loop for kappa from 0 by l below (* l 1000)
                do (let* ((y (expand-mask rho-pp kappa params))
                          (w (map 'vector #'ml-dsa-intt!
                                  (ml-dsa-matrix-ntt-mul a-hat (ml-dsa-ntt-vector y) k l)))
                          (w1 (map 'vector
                                   (lambda (p)
                                     (let ((r (make-ml-dsa-poly)))
                                       (dotimes (j 256 r)
                                         (setf (aref r j) (highbits (aref p j) gamma2)))))
                                   w))
                          (c-tilde (ml-dsa-shake256 ctilde-bytes mu (ml-dsa-w1-encode w1 params)))
                          (c-hat (ml-dsa-ntt (sample-in-ball c-tilde (ml-dsa-params-tau params))))
                          (cs1 (times-c c-hat s1-hat))
                          (cs2 (times-c c-hat s2-hat))
                          (z (map 'vector #'ml-dsa-poly-add y cs1))
                          (w-cs2 (map 'vector #'ml-dsa-poly-sub w cs2)))
                     (unless (or (ml-dsa-vector-inf-norm-at-least-p z (- gamma1 beta))
                                 (loop for p across w-cs2
                                       thereis (loop for c across p
                                                     thereis (>= (abs (lowbits c gamma2))
                                                                 (- gamma2 beta)))))
                       (let* ((ct0 (times-c c-hat t0-hat))
                              (h (make-array k))
                              (weight 0))
                         (dotimes (i k)
                           (let ((hi (make-array 256 :initial-element 0))
                                 (ct0i (aref ct0 i))
                                 (ri (aref w-cs2 i)))
                             (dotimes (j 256)
                               (let ((bit (make-hint (- (ml-dsa-mod-q-signed (aref ct0i j)))
                                                     (mod (+ (aref ri j) (aref ct0i j)) +ml-dsa-q+)
                                                     gamma2)))
                                 (setf (aref hi j) bit)
                                 (incf weight bit)))
                             (setf (aref h i) hi)))
                         (unless (or (ml-dsa-vector-inf-norm-at-least-p ct0 gamma2)
                                     (> weight omega))
                           ;; sigEncode (Algorithm 26)
                           (let ((sig (make-octet-vector (ml-dsa-params-sig-size params)))
                                 (pos ctilde-bytes))
                             (replace sig c-tilde)
                             (loop for p across z
                                   do (ml-dsa-pack-poly p z-bits gamma1 sig pos)
                                      (incf pos (* 32 z-bits)))
                             (replace sig (encode-hints h params) :start1 pos)
                             (return-from ml-dsa-sign-internal sig)))))))
          nil)))))

(defun ml-dsa-verify-internal (params pk message signature &key mu)
  "ML-DSA.Verify_internal (FIPS 204 Algorithm 8).  MESSAGE is M' (already
formatted by the caller); alternatively MU may be supplied directly.
Returns T if SIGNATURE is valid, NIL otherwise.  Never signals on malformed
input of the right length."
  (let ((k (ml-dsa-params-k params))
        (l (ml-dsa-params-l params))
        (gamma1 (ml-dsa-params-gamma1 params))
        (gamma2 (ml-dsa-params-gamma2 params))
        (ctilde-bytes (ml-dsa-params-ctilde-bytes params))
        (z-bits (ml-dsa-params-z-bits params)))
    (unless (and (typep pk '(simple-array (unsigned-byte 8) (*)))
                 (typep signature '(simple-array (unsigned-byte 8) (*)))
                 (= (length pk) (ml-dsa-params-pk-size params))
                 (= (length signature) (ml-dsa-params-sig-size params)))
      (return-from ml-dsa-verify-internal nil))
    (multiple-value-bind (rho t1) (ml-dsa-pk-decode pk params)
      ;; sigDecode (Algorithm 27)
      (let ((c-tilde (subseq signature 0 ctilde-bytes))
            (z (make-array l))
            (h (decode-hints signature (+ ctilde-bytes (* l 32 z-bits)) params)))
        (unless h
          (return-from ml-dsa-verify-internal nil))
        (dotimes (i l)
          (setf (aref z i)
                (ml-dsa-unpack-poly signature (+ ctilde-bytes (* i 32 z-bits)) z-bits gamma1)))
        (when (ml-dsa-vector-inf-norm-at-least-p z (- gamma1 (ml-dsa-params-beta params)))
          (return-from ml-dsa-verify-internal nil))
        (let* ((a-hat (expand-a rho params))
               (tr (ml-dsa-shake256 64 pk))
               (mu (or mu (ml-dsa-shake256 64 tr message)))
               (c-hat (ml-dsa-ntt (sample-in-ball c-tilde (ml-dsa-params-tau params))))
               ;; w'_approx = NTT^-1(A-hat o NTT(z) - c-hat o NTT(t1 * 2^d))
               (az (ml-dsa-matrix-ntt-mul a-hat (ml-dsa-ntt-vector z) k l))
               (w1 (make-array k)))
          (dotimes (i k)
            (let ((t1i (ml-dsa-poly-copy (aref t1 i)))
                  (azi (aref az i)))
              (dotimes (j 256)
                (setf (aref t1i j) (mod (ash (aref t1i j) +ml-dsa-d+) +ml-dsa-q+)))
              (let* ((ct1 (ml-dsa-pointwise c-hat (ml-dsa-ntt! t1i)))
                     (w (ml-dsa-intt! (ml-dsa-poly-sub azi ct1)))
                     (hi (aref h i))
                     (out (make-ml-dsa-poly)))
                (dotimes (j 256)
                  (setf (aref out j) (use-hint (aref hi j) (aref w j) gamma2)))
                (setf (aref w1 i) out))))
          (constant-time-equal
           c-tilde
           (ml-dsa-shake256 ctilde-bytes mu (ml-dsa-w1-encode w1 params))))))))

;;;; =========================================================================
;;;; External ("pure") Interface (FIPS 204, Section 5)
;;;; =========================================================================

(defun ml-dsa-format-message (message context)
  "M' = 0 || |ctx| || ctx || M (FIPS 204 Algorithms 2 and 3, pure variant)."
  (ml-dsa-concat (octet-vector 0 (length context)) context message))

(defun ml-dsa-keygen (params &optional seed)
  "ML-DSA.KeyGen (FIPS 204 Algorithm 1).  SEED, if supplied, is the 32-byte
xi and makes generation deterministic.  Returns (values public-key secret-key)."
  (ml-dsa-keygen-internal params (or seed (random-bytes 32))))

(defun ml-dsa-sign (params sk message &key (context (make-octet-vector 0)) randomizer)
  "ML-DSA.Sign (FIPS 204 Algorithm 2), pure variant.  RANDOMIZER, if
supplied, is the 32-byte rnd (all zeros gives the deterministic variant);
otherwise fresh randomness is used (the hedged variant).  Returns the
signature, or NIL if SK has the wrong length or CONTEXT exceeds 255 bytes."
  (when (and (= (length sk) (ml-dsa-params-sk-size params))
             (<= (length context) 255))
    (ml-dsa-sign-internal params sk (ml-dsa-format-message message context)
                          (or randomizer (random-bytes 32)))))

(defun ml-dsa-verify (params pk message signature &key (context (make-octet-vector 0)))
  "ML-DSA.Verify (FIPS 204 Algorithm 3), pure variant.  Returns T or NIL."
  (and (<= (length context) 255)
       (ml-dsa-verify-internal params pk (ml-dsa-format-message message context)
                               signature)))

;;;; Per-parameter-set entry points, empty context (TLS and X.509 usage).

(defun ml-dsa-44-keygen (&optional seed) (ml-dsa-keygen *ml-dsa-44* seed))
(defun ml-dsa-65-keygen (&optional seed) (ml-dsa-keygen *ml-dsa-65* seed))
(defun ml-dsa-87-keygen (&optional seed) (ml-dsa-keygen *ml-dsa-87* seed))

(defun ml-dsa-44-sign (sk message &optional randomizer)
  (ml-dsa-sign *ml-dsa-44* sk message :randomizer randomizer))
(defun ml-dsa-65-sign (sk message &optional randomizer)
  "Sign MESSAGE with ML-DSA-65 secret key SK (empty context).  RANDOMIZER,
if given, is the 32-byte rnd; otherwise the signature is hedged with fresh
randomness.  Returns the 3309-byte signature."
  (ml-dsa-sign *ml-dsa-65* sk message :randomizer randomizer))
(defun ml-dsa-87-sign (sk message &optional randomizer)
  (ml-dsa-sign *ml-dsa-87* sk message :randomizer randomizer))

(defun ml-dsa-44-verify (pk message signature)
  (ml-dsa-verify *ml-dsa-44* pk message signature))
(defun ml-dsa-65-verify (pk message signature)
  "Verify an ML-DSA-65 SIGNATURE on MESSAGE (empty context).  T or NIL."
  (ml-dsa-verify *ml-dsa-65* pk message signature))
(defun ml-dsa-87-verify (pk message signature)
  (ml-dsa-verify *ml-dsa-87* pk message signature))

(defun ml-dsa-params-for-algorithm (algorithm)
  "The parameter set for an OID-NAME keyword such as :MLDSA44, or NIL."
  (case algorithm
    (:mldsa44 *ml-dsa-44*)
    (:mldsa65 *ml-dsa-65*)
    (:mldsa87 *ml-dsa-87*)))
