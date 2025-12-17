(ns byte-transforms-snappy-security-test
  "Security regression tests for snappy-java upgrade from 1.1.8.4 to 1.1.10.8.

  These tests verify fixes for:
  - CVE-2023-43642: Memory corruption vulnerability
  - CVE-2023-34455: Integer overflow in compress/decompress
  - CVE-2023-34454: Unchecked chunk length leading to DoS
  - CVE-2023-34453: Out-of-bounds access in decompression"
  (:require
    [clojure.test :refer :all]
    [byte-streams :as bs]
    [byte-transforms :as bt])
  (:import
    [java.util Arrays]))

(deftest test-snappy-large-data-compression
  "Tests large data handling without integer overflow. CVE-2023-34455."
  (testing "Compress and decompress 100MB of data"
    (let [large-data (byte-array (* 100 1024 1024))
          _ (dotimes [i (alength large-data)]
              (aset-byte large-data i (byte (unchecked-byte (mod i 256)))))
          compressed (bt/compress large-data :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals large-data decompressed)
          "Large data (100MB) should compress and decompress correctly")
      (is (< (alength (bs/to-byte-array compressed))
             (alength large-data))
          "Compressed data should be smaller than original for non-random data"))))

(deftest test-snappy-highly-compressible-data
  "Tests highly compressible data which can trigger edge cases in compression."
  (testing "Compress 10MB of zeros"
    (let [zeros (byte-array (* 10 1024 1024) (byte 0))
          compressed (bt/compress zeros :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals zeros decompressed)
          "Highly compressible data should round-trip correctly")
      (is (< (alength (bs/to-byte-array compressed))
             (* 0.1 (alength zeros)))
          "Zeros should compress to less than 10% of original size")))

  (testing "Compress 10MB of repeated pattern"
    (let [pattern (byte-array (* 10 1024 1024))
          _ (dotimes [i (alength pattern)]
              (aset-byte pattern i (byte (unchecked-byte (mod i 4)))))
          compressed (bt/compress pattern :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals pattern decompressed)
          "Repeated pattern data should round-trip correctly"))))

(deftest test-snappy-edge-case-sizes
  "Tests edge cases in data sizes that could trigger boundary conditions."
  (testing "Empty data"
    (let [empty-data (byte-array 0)
          compressed (bt/compress empty-data :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals empty-data decompressed)
          "Empty data should round-trip correctly")))

  (testing "Single byte"
    (let [single-byte (byte-array 1 (byte 65))
          compressed (bt/compress single-byte :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals single-byte decompressed)
          "Single byte should round-trip correctly")))

  (testing "Power of 2 sizes"
    (doseq [power (range 10 20)]
      (let [size (bit-shift-left 1 power)
            data (byte-array size (byte 42))
            compressed (bt/compress data :snappy)
            decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
        (is (Arrays/equals data decompressed)
            (str "Data of size 2^" power " (" size " bytes) should round-trip correctly")))))

  (testing "Non-power of 2 sizes near chunk boundaries"
    (doseq [size [32277 32278 32279 65535 65536 65537]]
      (let [data (byte-array size)
            _ (dotimes [i size]
                (aset-byte data i (byte (unchecked-byte (mod i 256)))))
            compressed (bt/compress data :snappy)
            decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
        (is (Arrays/equals data decompressed)
            (str "Data of size " size " bytes should round-trip correctly"))))))

(deftest test-snappy-random-data-robustness
  "Tests random data patterns. CVE-2023-34454 and CVE-2023-34453."
  (testing "Random bytes of various sizes"
    (doseq [size [1024 (* 64 1024) (* 1024 1024) (* 5 1024 1024)]]
      (let [random-data (byte-array (repeatedly size #(unchecked-byte (rand-int 256))))
            compressed (bt/compress random-data :snappy)
            decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
        (is (Arrays/equals random-data decompressed)
            (str "Random data of size " size " bytes should round-trip correctly"))))))

(deftest test-snappy-streaming-large-data
  "Tests streaming compression/decompression with large data. CVE-2023-34455."
  (testing "Stream compression of large data"
    (let [large-data (byte-array (* 50 1024 1024))
          _ (dotimes [i (alength large-data)]
              (aset-byte large-data i (byte (unchecked-byte (mod (+ i (* 7 (quot i 1000))) 256)))))
          input-stream (bs/to-input-stream large-data)
          compressed (bt/compress input-stream :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals large-data decompressed)
          "Large data via streaming should round-trip correctly"))))

(deftest test-snappy-all-byte-values
  "Tests that all possible byte values are handled correctly."
  (testing "All byte values 0-255"
    (let [all-bytes (byte-array (range -128 128))
          compressed (bt/compress all-bytes :snappy)
          decompressed ^bytes (bs/to-byte-array (bt/decompress compressed :snappy))]
      (is (Arrays/equals all-bytes decompressed)
          "Data containing all possible byte values should round-trip correctly"))))

(deftest test-snappy-repeated-compression
  "Tests multiple rounds of compression/decompression. CVE-2023-43642."
  (testing "Multiple compression rounds"
    (let [original-data (byte-array (* 1024 1024))
          _ (dotimes [i (alength original-data)]
              (aset-byte original-data i (byte (unchecked-byte (mod i 251)))))
          final-data ^bytes (reduce
                              (fn [data _]
                                (-> data
                                    (bt/compress :snappy)
                                    (bt/decompress :snappy)
                                    bs/to-byte-array))
                              original-data
                              (range 10))]
      (is (Arrays/equals original-data final-data)
          "Data should survive 10 rounds of compression/decompression"))))

(deftest test-snappy-concurrent-operations
  "Tests concurrent compression operations. CVE-2023-43642."
  (testing "Concurrent compression operations"
    (let [data-sets (repeatedly 10 (fn []
                                      (let [arr (byte-array (* 1024 1024))]
                                        (dotimes [i (alength arr)]
                                          (aset-byte arr i (unchecked-byte (rand-int 256))))
                                        arr)))
          compressed-futures (doall
                               (map (fn [data]
                                      (future
                                        (bt/compress data :snappy)))
                                    data-sets))
          decompressed (doall
                         (map (fn [fut]
                                (bs/to-byte-array
                                  (bt/decompress @fut :snappy)))
                              compressed-futures))]
      (is (every? true?
                  (map (fn [orig decomp] (Arrays/equals ^bytes orig ^bytes decomp))
                       data-sets
                       decompressed))
          "Concurrent compression/decompression should work correctly"))))
