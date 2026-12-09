# Doğruluk Değerlendirmesi – Kasıtlı Hatalı Örnek Proje

*Oluşturulma: 2026-12-09T08:39:19 · esqa 1.0.0 · analiz `20261209-083915-9abe10` · süre 3.96 s*

Bu belge `esqa evaluate` komutu ile **otomatik** üretilir. Örnek projedeki her kasıtlı hata kaynak kodda `DEFECT:<id>` yorumu ile işaretlenmiştir; bir hatanın *tespit edildi* sayılması için aynı dosyada, işaretin ±tolerans satırı içinde ve beklenen hata sınıfıyla (CWE / bulgu türü / kural) eşleşen bir bulgu gerekir. Aynı satırdaki ilgisiz bir bulgu (ör. bir MISRA notu) tespit olarak sayılmaz.

## Özet

| Ölçüt | Değer |
|---|---|
| Beklenen kasıtlı hata | 46 |
| Tespit edilen | **46** (%100.0) |
| Tespit edilemeyen | 0 (-) |
| Temiz referans dosyalarda orta+ bulgu | 3 |
| İşaretsiz yüksek/kritik bulgu | 4 (4 doğrulanmış ek gerçek hata, 0 sınıflandırılmamış) |
| Doğrulanmış yanlış pozitif | 3 |
| Toplam açık bulgu | 184 |

### Gereksinim bazında (şartname bölüm 4 örnek hata listesi)

| Gereksinim | Beklenen | Tespit | Oran |
|---|---|---|---|
| Aşırı stack kullanımı | 4 | 4 | %100.0 |
| Bağımlılık zafiyetleri | 1 | 1 | %100.0 |
| Buffer overflow | 5 | 5 | %100.0 |
| Circular dependency | 1 | 1 | %100.0 |
| Dead code | 5 | 5 | %100.0 |
| Fonksiyon karmaşıklığı | 1 | 1 | %100.0 |
| Güvensiz fonksiyon | 1 | 1 | %100.0 |
| Güvensiz veri paylaşımı | 4 | 4 | %100.0 |
| Haberleşme protokolü veri doğrulama | 2 | 2 | %100.0 |
| Hatalı pointer kullanımı | 7 | 7 | %100.0 |
| Integer overflow | 4 | 4 | %100.0 |
| Kod tekrarı | 1 | 1 | %100.0 |
| Kodlama standardı | 5 | 5 | %100.0 |
| Siber güvenlik | 4 | 4 | %100.0 |
| Uninitialized variable | 1 | 1 | %100.0 |

### Araç katkısı

| Araç | Tespit ettiği hata | Yalnız bu aracın bulduğu |
|---|---|---|
| gcc | 19 | 1 |
| clang-tidy | 18 | 0 |
| cppcheck | 14 | 1 |
| semgrep | 8 | 4 |
| gcc-analyzer | 5 | 0 |
| cppcheck-misra | 5 | 1 |
| insecure_api | 4 | 2 |
| architecture | 4 | 2 |
| concurrency | 4 | 4 |
| gitleaks | 2 | 0 |
| stack | 1 | 1 |
| complexity | 1 | 1 |
| duplication | 1 | 1 |
| freertos | 1 | 1 |
| dependency_vulns | 1 | 1 |

Tek bir aracın tüm hataları bulamadığı, araçların birbirini tamamladığı görülmektedir; esqa bu nedenle birden fazla analizörün sonucunu birleştirip aynı hatayı tek bulgu olarak raporlar.

## Hata bazında sonuçlar

| ID | Gereksinim | Hata | Konum | Sonuç | Araç(lar) | Raporlanan bulgu |
|---|---|---|---|---|---|---|
| D01 | Buffer overflow | strcpy of unbounded input into a 16 byte stack buffer | `App/Src/comm.c:46` | ✅ | clang-tidy, cppcheck, gcc-analyzer, insecure_api | `gcc:-Wanalyzer-out-of-bounds` (critical) stack-based buffer overflow |
| D02 | Buffer overflow | Off-by-one loop writes s_gain[SENSOR_COUNT] | `App/Src/sensor.c:18` | ✅ | cppcheck, gcc | `cppcheck:arrayIndexOutOfBounds` (critical) Array 's_gain[8]' accessed at index 8, which is out of bounds. |
| D03 | Buffer overflow | Constant index 8 written into uint8_t frame[8] | `App/Src/config_store.c:122` | ✅ | clang-tidy, cppcheck | `cppcheck:arrayIndexOutOfBounds` (critical) Array 'frame[8]' accessed at index 8, which is out of bounds. |
| D04 | Integer overflow | Signed integer overflow in constant expression MAX_TICKS + 1000 | `App/Src/config_store.c:107` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-integer-overflow` (high) overflow in expression; result is -2147482649 with type 'int' |
| D05 | Integer overflow | Allocation size count * sizeof(record_t) computed from untrusted 32-bit count without overflow check | `App/Src/protocol.c:111` | ✅ | semgrep | `semgrep:esqa-protocol-tainted-alloc` (high) Allocation size derived from received data without validation. |
| D06 | Integer overflow | Implicit narrowing of uint32 expression into uint8_t percent | `App/Src/sensor.c:43` | ✅ | gcc | `gcc:-Wconversion` (low) conversion from 'unsigned int' to 'uint8_t' {aka 'unsigned char'} may change value |
| D07 | Uninitialized variable | 'result' is uninitialised when mode is neither 1 nor 2 | `App/Src/sensor.c:75` | ✅ | clang-tidy, gcc, gcc-analyzer | `gcc:-Wanalyzer-use-of-uninitialized-value` (high) use of uninitialized value 'result' |
| D08 | Hatalı pointer kullanımı | find_command() may return NULL and is dereferenced without a check | `App/Src/config_store.c:61` | ✅ | gcc, gcc-analyzer | `gcc:-Wanalyzer-null-dereference` (high) dereference of NULL '0' |
| D09 | Hatalı pointer kullanımı | Write through tmp after free (use after free) | `App/Src/logger.c:67` | ✅ | cppcheck, gcc, gcc-analyzer | `cppcheck:deallocuse` (critical) Dereferencing 'tmp' after it is deallocated / released |
| D10 | Hatalı pointer kullanımı | Double free of tmp | `App/Src/logger.c:68` | ✅ | cppcheck, gcc, gcc-analyzer | `cppcheck:deallocuse` (critical) Dereferencing 'tmp' after it is deallocated / released |
| D11 | Hatalı pointer kullanımı | Function returns the address of a local variable | `App/Src/config_store.c:93` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-analyzer-core.StackAddressEscape` (high) Address of stack memory associated with local variable 'defaults' returned to caller |
| D12 | Hatalı pointer kullanımı | Memory leak - 'tmp' is not freed on the early return path | `App/Src/logger.c:61` | ✅ | clang-tidy, cppcheck | `clang-tidy:clang-analyzer-unix.Malloc` (medium) Potential leak of memory pointed to by 'tmp' |
| D13 | Dead code | Unreachable statement after return | `App/Src/control.c:65` | ✅ | clang-tidy, cppcheck | `clang-tidy:clang-diagnostic-unreachable-code` (medium) code will never be executed |
| D14 | Dead code | Condition (setpoint > 1000 && setpoint < 500) is always false | `App/Src/control.c:53` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-tautological-overlap-compare` (medium) overlapping comparisons always evaluate to false |
| D15 | Dead code | Static function legacy_crc() is never called | `App/Src/config_store.c:31` | ✅ | architecture, clang-tidy, gcc | `clang-tidy:clang-diagnostic-unused-function` (low) unused function 'legacy_crc' |
| D16 | Dead code | Local variable 'retries' is never used | `App/Src/config_store.c:66` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-unused-variable` (low) unused variable 'retries' |
| D17 | Dead code | External function config_debug_dump() is never called | `App/Src/config_store.c:111` | ✅ | architecture | `esqa:arch.unused-function` (low) Kullanılmayan fonksiyon: config_debug_dump |
| D18 | Circular dependency | control.h and motor.h include each other (include cycle) and control <-> motor call each other | `App/Src/control.c:7, App/Src/control.c, App/Inc/control.h` | ✅ | architecture | `esqa:arch.include-cycle` (medium) Döngüsel #include bağımlılığı: App/Inc/control.h → App/Inc/motor.h → App/Inc/control.h |
| D19 | Aşırı stack kullanımı | 4 KB local array in logger_flush() | `App/Src/logger.c:35` | ✅ | stack | `esqa:stack.frame` (high) Büyük stack çerçevesi: logger_flush (4128 bayt) |
| D20 | Aşırı stack kullanımı | Unbounded recursion in config_checksum() | `App/Src/config_store.c:102` | ✅ | architecture, clang-tidy | `clang-tidy:misc-no-recursion` (medium) function 'config_checksum' is within a recursive call chain |
| D21 | Güvensiz veri paylaşımı | g_rx_count is modified in USART3_IRQHandler and read-modify-written in comm_task without critical section or volatile | `App/Src/comm.c:72, Core/Src/stm32f7xx_it.c:20` | ✅ | concurrency | `esqa:conc.isr-task-race` (high) Veri yarışı (ISR ↔ görev): g_rx_count |
| D22 | Güvensiz veri paylaşımı | logger_write() updates the shared log ring from several tasks without a mutex | `App/Src/logger.c:30` | ✅ | concurrency | `esqa:conc.task-task-race` (high) Veri yarışı (görev ↔ görev): s_log_head |
| D23 | Buffer overflow | sprintf into a 24 byte buffer with an unbounded %s argument | `App/Src/logger.c:28` | ✅ | insecure_api | `esqa:api.sprintf` (high) Güvensiz fonksiyon kullanımı: sprintf() |
| D24 | Güvensiz fonksiyon | Externally controlled format string passed to snprintf | `App/Src/comm.c:54` | ✅ | clang-tidy, gcc, semgrep | `clang-tidy:clang-diagnostic-format-security` (high) format string is not a string literal (potentially insecure) |
| D25 | Siber güvenlik | Hard-coded maintenance API key | `App/Src/crypto_util.c:8` | ✅ | gitleaks, semgrep | `semgrep:esqa-hardcoded-credential` (critical) Hard-coded credential / key in 'maintenance_api_key' |
| D26 | Siber güvenlik | rand() used to generate a security nonce | `App/Src/crypto_util.c:13` | ✅ | clang-tidy, insecure_api | `clang-tidy:cert-msc30-c` (medium) rand() has limited randomness |
| D27 | Haberleşme protokolü veri doğrulama | memcpy length taken from the received frame without validation (32 byte destination) | `App/Src/protocol.c:86` | ✅ | semgrep | `semgrep:esqa-protocol-tainted-length` (high) A length taken from received data ('len') is used as copy size without being validated aga |
| D28 | Haberleşme protokolü veri doğrulama | Handler table indexed with an unvalidated command byte from the frame | `App/Src/protocol.c:94` | ✅ | semgrep | `semgrep:esqa-protocol-tainted-index` (high) Array/table index 'cmd' comes from received data and is not range checked before use (out- |
| D29 | Kodlama standardı | Return value of config_write() is ignored | `App/Src/protocol.c:50` | ✅ | cppcheck-misra | `misra-c2012-17.7` (medium) MISRA C:2012 Rule 17.7: Values returned by non-void functions are used |
| D30 | Fonksiyon karmaşıklığı | protocol_state_machine() has a cyclomatic complexity far above the limit | `App/Src/protocol.c:130` | ✅ | complexity | `esqa:complexity.ccn` (high) Yüksek döngüsel karmaşıklık: protocol_state_machine (CCN=32) |
| D31 | Kod tekrarı | sensor_filter_channel_a/b are duplicated code | `App/Src/sensor.c:78` | ✅ | duplication | `esqa:duplication` (medium) Kod tekrarı: 31 satır (142 token) |
| D32 | Kodlama standardı | Signed/unsigned comparison | `App/Src/sensor.c:146` | ✅ | clang-tidy, cppcheck-misra, gcc | `misra-c2012-10.4` (medium) MISRA C:2012 Rule 10.4: Operands of arithmetic conversions have the same essential type ca |
| D33 | Hatalı pointer kullanımı | memset uses sizeof(pointer) instead of sizeof(*s) | `App/Src/crypto_util.c:30` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:bugprone-sizeof-expression` (high) suspicious usage of 'sizeof(A*)'; pointer to aggregate |
| D34 | Kodlama standardı | Assignment used as condition (s_state = CTRL_STOP) | `App/Src/control.c:28` | ✅ | clang-tidy, cppcheck-misra, gcc | `clang-tidy:bugprone-assignment-in-if-condition` (medium) an assignment within an 'if' condition is bug-prone |
| D35 | Kodlama standardı | Missing break - implicit fallthrough from CTRL_RAMP to CTRL_HOLD | `App/Src/control.c:43` | ✅ | clang-tidy, cppcheck-misra, gcc | `gcc:-Wimplicit-fallthrough=` (medium) this statement may fall through |
| D36 | Integer overflow | Shift count >= width of type (1U << 32) | `App/Src/control.c:70` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-shift-count-overflow` (high) shift count >= width of type |
| D39 | Kodlama standardı | Possible division by zero when count == 0 | `App/Src/sensor.c:60` | ✅ | cppcheck | `cppcheck:zerodivcond` (high) Either the condition 'count==0U' is redundant or there is division by zero at line 60. |
| D40 | Aşırı stack kullanımı | Variable length array sized from untrusted frame byte | `App/Src/protocol.c:102` | ✅ | cppcheck-misra, gcc | `gcc:-Wvla` (medium) ISO C90 forbids variable length array 'scratch' |
| D41 | Güvensiz veri paylaşımı | ISR-written flag g_tx_done polled in a busy loop without volatile | `App/Src/comm.c:34, Core/Src/stm32f7xx_it.c:24` | ✅ | concurrency | `esqa:conc.missing-volatile` (medium) ISR ile paylaşılan değişken volatile değil: g_tx_done |
| D43 | Buffer overflow | strncpy with bound == destination size may leave the string unterminated | `App/Src/crypto_util.c:18` | ✅ | gcc, semgrep | `semgrep:esqa-strncpy-unterminated` (medium) strncpy with a bound equal to the destination size does not null-terminate the result when |
| D44 | Siber güvenlik | Hard-coded administrator password | `App/Src/crypto_util.c:9` | ✅ | gitleaks, semgrep | `semgrep:esqa-hardcoded-credential` (critical) Hard-coded credential / key in 'maintenance_api_key' |
| D45 | Siber güvenlik | Password compared with non constant-time strcmp | `App/Src/crypto_util.c:25` | ✅ | semgrep | `semgrep:esqa-timing-unsafe-compare` (medium) Secret data is compared with a non constant-time function; the comparison time leaks how m |
| D46 | Aşırı stack kullanımı | logger task gets 128 words (512 B) of stack but its worst case call chain needs > 4 KB | `Core/Src/main.c:76` | ✅ | freertos | `esqa:rtos.task-stack-overflow` (critical) Görev stack taşması riski: logger (512 B < 4352 B) |
| D47 | Güvensiz veri paylaşımı | g_error_count incremented from TIM2 ISR and from control task without protection | `App/Src/control.c:62, Core/Src/stm32f7xx_it.c:37` | ✅ | concurrency | `esqa:conc.isr-task-race` (high) Veri yarışı (ISR ↔ görev): g_error_count |
| D48 | Hatalı pointer kullanımı | Memory obtained with malloc() is released with vPortFree() (mismatched allocator) | `Core/Src/main.c:53` | ✅ | insecure_api | `esqa:mem.mismatched-dealloc` (high) Uyumsuz bellek serbest bırakma: vPortFree() |
| D49 | Bağımlılık zafiyetleri | Vendored FreeRTOS kernel V10.4.1 is affected by CVE-2021-31571 / CVE-2021-31572 / CVE-2021-32020 (CVE-2021-43997 concerns MPU ports only and must be reported as not applicable) | `Middlewares/Third_Party/FreeRTOS/Source/include/task.h` | ✅ | dependency_vulns | `esqa:vuln.CVE-2021-31571` (critical) FreeRTOS-Kernel 10.4.1: CVE-2021-31571 |
## Yanlış pozitif değerlendirmesi

Temiz olarak tanımlanan referans dosyalarda raporlanan orta ve üzeri bulgular ve sınıflandırmaları:

| Dosya:Satır | Kural | Sınıflandırma | Gerekçe |
|---|---|---|---|
| `App/Src/ringbuf.c:30` | `misra-c2012-10.8` | Yanlış pozitif | cppcheck MISRA add-on computes the essential type of '(head + 1U) & RINGBUF_MASK' after integer promotion (unsigned int) instead of the MISRA essential type (uint16_t); casting it to uint16_t is not a cast to a wider type, Rule 10.8 is not violated. |
| `App/Src/ringbuf.c:53` | `misra-c2012-10.8` | Yanlış pozitif | cppcheck MISRA add-on computes the essential type of '(head + 1U) & RINGBUF_MASK' after integer promotion (unsigned int) instead of the MISRA essential type (uint16_t); casting it to uint16_t is not a cast to a wider type, Rule 10.8 is not violated. |
| `App/Src/ringbuf.c:66` | `misra-c2012-10.8` | Yanlış pozitif | cppcheck MISRA add-on computes the essential type of '(head + 1U) & RINGBUF_MASK' after integer promotion (unsigned int) instead of the MISRA essential type (uint16_t); casting it to uint16_t is not a cast to a wider type, Rule 10.8 is not violated. |

Hiçbir kasıtlı hata işaretine yakın olmayan yüksek/kritik bulgular aşağıdadır. Bunlar ya kasıtlı hataların yan etkileri, ya örnek koddaki gerçek ek sorunlar ya da yanlış pozitiflerdir; triage ekranında `false_positive` / `confirmed` olarak sınıflandırılmalıdır:

| Dosya:Satır | Önem | Araç | Kural | Başlık | Sınıflandırma | Gerekçe |
|---|---|---|---|---|---|---|
| `App/Src/comm.c:86` | high | clang-tidy | `clang-tidy:clang-analyzer-core.CallAndMessage` | 2nd function call argument is an uninitialized value | Doğru pozitif (ek gerçek hata) | Genuine extra defect: when 0x0D arrives before two bytes were received, frame[1] is read uninitialised (local array, len < 2). Not an injected defect, found by clang-analyzer. |
| `App/Src/logger.c:20` | high | concurrency | `esqa:conc.task-task-race` | Veri yarışı (görev ↔ görev): s_log_lines | Doğru pozitif (ek gerçek hata) | Same root cause as D22: the log buffer is shared by four tasks without a mutex; logger_init() clears it while producer tasks may already write. |
| `App/Src/logger.c:65` | high | clang-tidy | `clang-tidy:clang-analyzer-security.insecureAPI.strcpy` | Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer | Doğru pozitif (ek gerçek hata) | Use of the banned strcpy() API (bounded only by equal buffer sizes) - policy violation, CERT STR31-C. |
| `App/Src/sensor.c:166` | high | gcc | `gcc:-Wmaybe-uninitialized` | 'result' may be used uninitialized | Doğru pozitif (ek gerçek hata) | Consequence of D07 reported by GCC at the inlined use site of sensor_calibrate(). |

Bilinen yanlış pozitif kalıpları (`backend/esqa/rules/false_positives.yaml`) otomatik olarak bastırılır ve raporda gerekçesiyle listelenir; projeye özgü yanlış pozitifler satır içi `esqa-suppress` yorumu, `esqa.yml` bastırma kuralı veya arayüzdeki triage işlemi ile denetim izi korunarak yönetilir.

> **Not:** Otomatik analiz sonuçları standartlara uygunluğu tek başına kanıtlamaz. Tespit oranı yalnızca bu örnek projedeki kasıtlı hatalar için geçerlidir; gerçek projelerde araçların kapsamı, derleme yapılandırmasına ve kodun yapısına bağlıdır.
