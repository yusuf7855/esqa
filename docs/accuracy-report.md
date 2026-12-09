# Doğruluk Değerlendirmesi – Kasıtlı Hatalı Örnek Proje

*Oluşturulma: 2026-12-09T09:37:20 · esqa 1.0.0 · analiz `20261209-093716-077af8` · süre 4.06 s*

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
| Toplam açık bulgu | 182 |
| Statik analiz kapsamı dışındaki bilinen hata (orana dahil değil) | 4 (0 tanesi yine de tespit edildi) |

### Gereksinim bazında

Şartnamenin 4. bölümündeki örnek hata listesi ilk sırada, örnek projeye eklenen diğer hata sınıfları (güvenlik, haberleşme, kodlama standardı vb.) *ek* olarak gösterilmiştir.

| Gereksinim | Kaynak | Beklenen | Tespit | Oran |
|---|---|---|---|---|
| Buffer overflow | şartname örneği | 5 | 5 | %100.0 |
| Integer overflow | şartname örneği | 4 | 4 | %100.0 |
| Uninitialized variable | şartname örneği | 1 | 1 | %100.0 |
| Hatalı pointer kullanımı | şartname örneği | 7 | 7 | %100.0 |
| Dead code | şartname örneği | 5 | 5 | %100.0 |
| Circular dependency | şartname örneği | 1 | 1 | %100.0 |
| Aşırı stack kullanımı | şartname örneği | 4 | 4 | %100.0 |
| Güvensiz veri paylaşımı | şartname örneği | 4 | 4 | %100.0 |
| Bağımlılık zafiyetleri | ek | 1 | 1 | %100.0 |
| Fonksiyon karmaşıklığı | ek | 1 | 1 | %100.0 |
| Güvensiz fonksiyon | ek | 1 | 1 | %100.0 |
| Haberleşme protokolü veri doğrulama | ek | 2 | 2 | %100.0 |
| Kod tekrarı | ek | 1 | 1 | %100.0 |
| Kodlama standardı | ek | 5 | 5 | %100.0 |
| Siber güvenlik | ek | 4 | 4 | %100.0 |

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
| D05 | Integer overflow | Allocation size count * sizeof(record_t) computed from untrusted 32-bit count without overflow check | `App/Src/protocol.c:118` | ✅ | semgrep | `semgrep:esqa-protocol-tainted-alloc` (high) Allocation size derived from received data without validation. |
| D06 | Integer overflow | Implicit narrowing of uint32 expression into uint8_t percent | `App/Src/sensor.c:43` | ✅ | gcc | `gcc:-Wconversion` (low) conversion from 'unsigned int' to 'uint8_t' {aka 'unsigned char'} may change value |
| D07 | Uninitialized variable | 'result' is uninitialised when mode is neither 1 nor 2 | `App/Src/sensor.c:75` | ✅ | clang-tidy, gcc, gcc-analyzer | `gcc:-Wanalyzer-use-of-uninitialized-value` (high) use of uninitialized value 'result' |
| D08 | Hatalı pointer kullanımı | find_command() may return NULL and is dereferenced without a check | `App/Src/config_store.c:61` | ✅ | gcc, gcc-analyzer | `gcc:-Wanalyzer-null-dereference` (high) dereference of NULL '0' |
| D09 | Hatalı pointer kullanımı | Write through tmp after free (use after free) | `App/Src/logger.c:68` | ✅ | cppcheck, gcc, gcc-analyzer | `cppcheck:deallocuse` (critical) Dereferencing 'tmp' after it is deallocated / released |
| D10 | Hatalı pointer kullanımı | Double free of tmp | `App/Src/logger.c:69` | ✅ | cppcheck, gcc, gcc-analyzer | `cppcheck:deallocuse` (critical) Dereferencing 'tmp' after it is deallocated / released |
| D11 | Hatalı pointer kullanımı | Function returns the address of a local variable | `App/Src/config_store.c:93` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-analyzer-core.StackAddressEscape` (high) Address of stack memory associated with local variable 'defaults' returned to caller |
| D12 | Hatalı pointer kullanımı | Memory leak - 'tmp' is not freed on the early return path | `App/Src/logger.c:62` | ✅ | clang-tidy, cppcheck | `clang-tidy:clang-analyzer-unix.Malloc` (medium) Potential leak of memory pointed to by 'tmp' |
| D13 | Dead code | Unreachable statement after return | `App/Src/control.c:65` | ✅ | clang-tidy, cppcheck | `clang-tidy:clang-diagnostic-unreachable-code` (medium) code will never be executed |
| D14 | Dead code | Condition (setpoint > 1000 && setpoint < 500) is always false | `App/Src/control.c:53` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-tautological-overlap-compare` (medium) overlapping comparisons always evaluate to false |
| D15 | Dead code | Static function legacy_crc() is never called | `App/Src/config_store.c:31` | ✅ | architecture, clang-tidy, gcc | `clang-tidy:clang-diagnostic-unused-function` (low) unused function 'legacy_crc' |
| D16 | Dead code | Local variable 'retries' is never used | `App/Src/config_store.c:66` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-unused-variable` (low) unused variable 'retries' |
| D17 | Dead code | External function config_debug_dump() is never called | `App/Src/config_store.c:111` | ✅ | architecture | `esqa:arch.unused-function` (low) Kullanılmayan fonksiyon: config_debug_dump |
| D18 | Circular dependency | control.h and motor.h include each other (include cycle) and control <-> motor call each other | `App/Src/control.c:7, App/Src/control.c, App/Inc/control.h` | ✅ | architecture | `esqa:arch.include-cycle` (medium) Döngüsel #include bağımlılığı: App/Inc/control.h → App/Inc/motor.h → App/Inc/control.h |
| D19 | Aşırı stack kullanımı | 4 KB local array in logger_flush() | `App/Src/logger.c:36` | ✅ | stack | `esqa:stack.frame` (high) Büyük stack çerçevesi: logger_flush (4128 bayt) |
| D20 | Aşırı stack kullanımı | Unbounded recursion in config_checksum() | `App/Src/config_store.c:102` | ✅ | architecture, clang-tidy | `clang-tidy:misc-no-recursion` (medium) function 'config_checksum' is within a recursive call chain |
| D21 | Güvensiz veri paylaşımı | g_rx_count is modified in USART3_IRQHandler and read-modify-written in comm_task without critical section or volatile | `App/Src/comm.c:72, Core/Src/stm32f7xx_it.c:20` | ✅ | concurrency | `esqa:conc.isr-task-race` (high) Veri yarışı (ISR ↔ görev): g_rx_count |
| D22 | Güvensiz veri paylaşımı | logger_write() updates the shared log ring from several tasks without a mutex | `App/Src/logger.c:31` | ✅ | concurrency | `esqa:conc.task-task-race` (high) Veri yarışı (görev ↔ görev): s_log_head |
| D23 | Buffer overflow | sprintf into a 24 byte buffer with an unbounded %s argument | `App/Src/logger.c:29` | ✅ | insecure_api | `esqa:api.sprintf` (high) Güvensiz fonksiyon kullanımı: sprintf() |
| D24 | Güvensiz fonksiyon | Externally controlled format string passed to snprintf | `App/Src/comm.c:54` | ✅ | clang-tidy, gcc, semgrep | `clang-tidy:clang-diagnostic-format-security` (high) format string is not a string literal (potentially insecure) |
| D25 | Siber güvenlik | Hard-coded maintenance API key | `App/Src/crypto_util.c:8` | ✅ | gitleaks, semgrep | `semgrep:esqa-hardcoded-credential` (critical) Hard-coded credential / key in 'maintenance_api_key' |
| D26 | Siber güvenlik | rand() used to generate a security nonce | `App/Src/crypto_util.c:13` | ✅ | clang-tidy, insecure_api | `clang-tidy:cert-msc30-c` (medium) rand() has limited randomness |
| D27 | Haberleşme protokolü veri doğrulama | memcpy length taken from the received frame without validation (32 byte destination) | `App/Src/protocol.c:93` | ✅ | semgrep | `semgrep:esqa-protocol-tainted-length` (high) A length taken from received data ('len') is used as copy size without being validated aga |
| D28 | Haberleşme protokolü veri doğrulama | Handler table indexed with an unvalidated command byte from the frame | `App/Src/protocol.c:101` | ✅ | semgrep | `semgrep:esqa-protocol-tainted-index` (high) Array/table index 'cmd' comes from received data and is not range checked before use (out- |
| D29 | Kodlama standardı | Return value of config_write() is ignored | `App/Src/protocol.c:57` | ✅ | cppcheck-misra | `misra-c2012-17.7` (medium) MISRA C:2012 Rule 17.7: Values returned by non-void functions are used |
| D30 | Fonksiyon karmaşıklığı | protocol_state_machine() has a cyclomatic complexity far above the limit | `App/Src/protocol.c:137` | ✅ | complexity | `esqa:complexity.ccn` (high) Yüksek döngüsel karmaşıklık: protocol_state_machine (CCN=32) |
| D31 | Kod tekrarı | sensor_filter_channel_a/b are duplicated code | `App/Src/sensor.c:78` | ✅ | duplication | `esqa:duplication` (low) Kod tekrarı: aynı dosya içinde 29 satır |
| D32 | Kodlama standardı | Signed/unsigned comparison | `App/Src/sensor.c:146` | ✅ | clang-tidy, cppcheck-misra, gcc | `misra-c2012-10.4` (medium) MISRA C:2012 Rule 10.4: Operands of arithmetic conversions have the same essential type ca |
| D33 | Hatalı pointer kullanımı | memset uses sizeof(pointer) instead of sizeof(*s) | `App/Src/crypto_util.c:30` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:bugprone-sizeof-expression` (high) suspicious usage of 'sizeof(A*)'; pointer to aggregate |
| D34 | Kodlama standardı | Assignment used as condition (s_state = CTRL_STOP) | `App/Src/control.c:28` | ✅ | clang-tidy, cppcheck-misra, gcc | `clang-tidy:bugprone-assignment-in-if-condition` (medium) an assignment within an 'if' condition is bug-prone |
| D35 | Kodlama standardı | Missing break - implicit fallthrough from CTRL_RAMP to CTRL_HOLD | `App/Src/control.c:43` | ✅ | clang-tidy, cppcheck-misra, gcc | `gcc:-Wimplicit-fallthrough=` (medium) this statement may fall through |
| D36 | Integer overflow | Shift count >= width of type (1U << 32) | `App/Src/control.c:70` | ✅ | clang-tidy, cppcheck, gcc | `clang-tidy:clang-diagnostic-shift-count-overflow` (high) shift count >= width of type |
| D39 | Kodlama standardı | Possible division by zero when count == 0 | `App/Src/sensor.c:60` | ✅ | cppcheck | `cppcheck:zerodivcond` (high) Either the condition 'count==0U' is redundant or there is division by zero at line 60. |
| D40 | Aşırı stack kullanımı | Variable length array sized from untrusted frame byte | `App/Src/protocol.c:109` | ✅ | cppcheck-misra, gcc | `gcc:-Wvla` (medium) ISO C90 forbids variable length array 'scratch' |
| D41 | Güvensiz veri paylaşımı | ISR-written flag g_tx_done polled in a busy loop without volatile | `App/Src/comm.c:34, Core/Src/stm32f7xx_it.c:24` | ✅ | concurrency | `esqa:conc.missing-volatile` (medium) ISR ile paylaşılan değişken volatile değil: g_tx_done |
| D43 | Buffer overflow | strncpy with bound == destination size may leave the string unterminated | `App/Src/crypto_util.c:18` | ✅ | gcc, semgrep | `semgrep:esqa-strncpy-unterminated` (medium) strncpy with a bound equal to the destination size does not null-terminate the result when |
| D44 | Siber güvenlik | Hard-coded administrator password | `App/Src/crypto_util.c:9` | ✅ | gitleaks, semgrep | `semgrep:esqa-hardcoded-credential` (critical) Hard-coded credential / key in 'maintenance_api_key' |
| D45 | Siber güvenlik | Password compared with non constant-time strcmp | `App/Src/crypto_util.c:25` | ✅ | semgrep | `semgrep:esqa-timing-unsafe-compare` (medium) Secret data is compared with a non constant-time function; the comparison time leaks how m |
| D46 | Aşırı stack kullanımı | logger task gets 128 words (512 B) of stack but its worst case call chain needs > 4 KB | `Core/Src/main.c:79` | ✅ | freertos | `esqa:rtos.task-stack-overflow` (critical) Görev stack taşması riski: logger (512 B < 4352 B) |
| D47 | Güvensiz veri paylaşımı | g_error_count incremented from TIM2 ISR and from control task without protection | `App/Src/control.c:62, Core/Src/stm32f7xx_it.c:37` | ✅ | concurrency | `esqa:conc.isr-task-race` (high) Veri yarışı (ISR ↔ görev): g_error_count |
| D48 | Hatalı pointer kullanımı | Memory obtained with malloc() is released with vPortFree() (mismatched allocator) | `Core/Src/main.c:55` | ✅ | insecure_api | `esqa:mem.mismatched-dealloc` (high) Uyumsuz bellek serbest bırakma: vPortFree() |
| D49 | Bağımlılık zafiyetleri | Vendored FreeRTOS kernel V10.4.1 is affected by CVE-2021-31571 / CVE-2021-31572 / CVE-2021-32020 (CVE-2021-43997 concerns MPU ports only and must be reported as not applicable) | `Middlewares/Third_Party/FreeRTOS/Source/include/task.h` | ✅ | dependency_vulns | `esqa:vuln.CVE-2021-31571` (critical) FreeRTOS-Kernel 10.4.1: CVE-2021-31571 |

## Tespit edilen hataların ayrıntıları

Her tespit için raporlanan bulgunun dosya adı, satır numarası, önem seviyesi, açıklaması ve önerilen çözüm. *Önerilen çözüm* sütununda örnek projenin doğrulanmış düzeltmesi varsa o, yoksa aracın önerisi gösterilir.

| ID | Dosya:Satır | Önem | CWE | Açıklama | Önerilen çözüm |
|---|---|---|---|---|---|
| D01 | `App/Src/comm.c:46` | critical | CWE-121, CWE-125, CWE-787, CWE-788 | stack-based buffer overflow | Dizi indeksinin 0..N-1 aralığında olduğunu garanti edin; döngü koşullarında '<=' yerine '<' kullanın ve dış kaynaklı indeksleri doğrulayın. |
| D02 | `App/Src/sensor.c:20` | critical | CWE-193, CWE-787, CWE-788 | Array 's_gain[8]' accessed at index 8, which is out of bounds. | Dizi indeksinin 0..N-1 aralığında olduğunu garanti edin; döngü koşullarında '<=' yerine '<' kullanın ve dış kaynaklı indeksleri doğrulayın. |
| D03 | `App/Src/config_store.c:122` | critical | CWE-125, CWE-787, CWE-788 | Array 'frame[8]' accessed at index 8, which is out of bounds. | Dizi indeksinin 0..N-1 aralığında olduğunu garanti edin; döngü koşullarında '<=' yerine '<' kullanın ve dış kaynaklı indeksleri doğrulayın. |
| D04 | `App/Src/config_store.c:107` | high | CWE-190 | overflow in expression; result is -2147482649 with type 'int' | İşlemi daha geniş bir tipte yapın veya işlemden önce taşma kontrolü ekleyin (ör. a > MAX / b). Sabit ifadelerin tip sınırlarını aşmadığından emin olun. |
| D05 | `App/Src/protocol.c:118` | high | CWE-20, CWE-789 | Allocation size derived from received data without validation. | Ayrılacak boyutu üst sınır ile doğrulayın; gömülü sistemlerde dinamik bellekten kaçının. |
| D06 | `App/Src/sensor.c:43` | low | CWE-197, CWE-681 | conversion from 'unsigned int' to 'uint8_t' {aka 'unsigned char'} may change value | Daraltan dönüşümleri açık cast ile ve değer aralığı kontrolüyle yapın; MISRA C 10.x essential type kurallarına uyun. |
| D07 | `App/Src/sensor.c:75` | high | CWE-457 | use of uninitialized value 'result' | Değişkeni tanımlandığı yerde başlatın veya tüm kod yollarında atama yapıldığından emin olun (MISRA C 9.1). |
| D08 | `App/Src/config_store.c:61` | high | CWE-476 | dereference of NULL '0' | Pointer'ı kullanmadan önce NULL kontrolü yapın; NULL döndürebilen fonksiyonların dönüşünü daima kontrol edin. |
| D09 | `App/Src/logger.c:68` | critical | CWE-416 | Dereferencing 'tmp' after it is deallocated / released | free() sonrasında pointer'ı NULL yapın ve serbest bırakılmış belleğe erişmeyin. |
| D10 | `App/Src/logger.c:68` | critical | CWE-416 | Dereferencing 'tmp' after it is deallocated / released | free() sonrasında pointer'ı NULL yapın ve serbest bırakılmış belleğe erişmeyin. |
| D11 | `App/Src/config_store.c:93` | high | CWE-562 | Address of stack memory associated with local variable 'defaults' returned to caller | Otomatik (stack) değişkenlerin adresini fonksiyon dışına döndürmeyin; static/çağıran tarafından sağlanan tampon kullanın. |
| D12 | `App/Src/logger.c:62` | medium | CWE-401 | Potential leak of memory pointed to by 'tmp' | Tüm çıkış yollarında ayrılan kaynakları serbest bırakın; gömülü sistemlerde dinamik bellek yerine statik havuz tercih edin. |
| D13 | `App/Src/control.c:65` | medium | CWE-561 | code will never be executed | Erişilemeyen kodu kaldırın veya mantık hatasını düzeltin (MISRA C 2.1/2.2). |
| D14 | `App/Src/control.c:53` | medium | CWE-570, CWE-571 | overlapping comparisons always evaluate to false | Koşulu gözden geçirin; her zaman doğru/yanlış olan ifadeler genellikle mantık hatasına işaret eder. |
| D15 | `App/Src/config_store.c:31` | low | CWE-561 | unused function 'legacy_crc' | Kullanılmayan fonksiyonu kaldırın veya kullanım amacını belgeleyin. |
| D16 | `App/Src/config_store.c:66` | low | CWE-563 | unused variable 'retries' | Kullanılmayan değişkeni kaldırın. |
| D17 | `App/Src/config_store.c:111` | low | CWE-561 | Kullanılmayan fonksiyon: config_debug_dump | Kullanılmayan fonksiyonu kaldırın veya kullanım amacını belgeleyin. |
| D18 | `App/Inc/control.h:8` | medium | CWE-1047 | Döngüsel #include bağımlılığı: App/Inc/control.h → App/Inc/motor.h → App/Inc/control.h | Modüller arasındaki döngüyü ortak arayüz/başlık dosyası ile veya bağımlılığı tersine çevirerek (callback, olay) kırın. |
| D19 | `App/Src/logger.c:34` | high | CWE-400, CWE-770 | Büyük stack çerçevesi: logger_flush (4128 bayt) | Büyük yerel dizileri static/global tampona taşıyın veya boyutunu küçültün. |
| D20 | `App/Src/config_store.c:96` | medium | CWE-674 | function 'config_checksum' is within a recursive call chain | Özyinelemeyi iteratif çözümle değiştirin (MISRA C 17.2); stack tüketimi statik olarak sınırlandırılamaz. |
| D21 | `App/Src/comm.c:72` | high | CWE-362, CWE-366 | Veri yarışı (ISR ↔ görev): g_rx_count | Paylaşılan veriye erişimi kritik bölge (taskENTER_CRITICAL / mutex) ile koruyun veya atomik işlemler kullanın. |
| D22 | `App/Src/logger.c:31` | high | CWE-362, CWE-820 | Veri yarışı (görev ↔ görev): s_log_head | Paylaşılan veriye erişimi kritik bölge (taskENTER_CRITICAL / mutex) ile koruyun veya atomik işlemler kullanın. |
| D23 | `App/Src/logger.c:29` | high | CWE-120, CWE-676 | Güvensiz fonksiyon kullanımı: sprintf() | sprintf yerine snprintf(buf, sizeof buf, ...) kullanın. |
| D24 | `App/Src/comm.c:54` | high | CWE-134 | format string is not a string literal (potentially insecure) | Biçim dizgesi olarak asla dış kaynaklı veri kullanmayın: printf("%s", msg). |
| D25 | `App/Src/crypto_util.c:8` | critical | CWE-259, CWE-321, CWE-798 | Hard-coded credential / key in 'maintenance_api_key' | Kimlik bilgilerini cihaz bazlı provisioning ve güvenli depolama (OTP/secure element) ile yönetin. |
| D26 | `App/Src/crypto_util.c:13` | medium | CWE-330, CWE-338 | rand() has limited randomness | Güvenlik amaçlı rastgele sayılar için donanım TRNG veya kriptografik DRBG kullanın. |
| D27 | `App/Src/protocol.c:93` | high | CWE-20, CWE-130, CWE-787 | A length taken from received data ('len') is used as copy size without being validated against the destination size | Uzunluk alanını hedef tampon boyutu ve gelen çerçeve uzunluğu ile karşılaştırın; geçersizse çerçeveyi reddedin. |
| D28 | `App/Src/protocol.c:101` | high | CWE-20, CWE-125, CWE-129 | Array/table index 'cmd' comes from received data and is not range checked before use (out-of-bounds access / jump through arbitrary function pointer). | İndeksi kullanmadan önce dizi boyutu ile karşılaştırın (idx < N). |
| D29 | `App/Src/protocol.c:57` | medium | - | MISRA C:2012 Rule 17.7: Values returned by non-void functions are used | MISRA C:2012 kuralına uygun olacak şekilde kodu düzenleyin veya resmi bir sapma (deviation) kaydı oluşturun. |
| D30 | `App/Src/protocol.c:137` | high | - | Yüksek döngüsel karmaşıklık: protocol_state_machine (CCN=32) | Fonksiyonu daha küçük, tek sorumluluklu alt fonksiyonlara bölün; durum makineleri için tablo tabanlı yaklaşım kullanın. |
| D31 | `App/Src/sensor.c:75` | low | CWE-1041 | Kod tekrarı: aynı dosya içinde 29 satır | Tekrarlanan kodu ortak bir fonksiyona taşıyın (DRY); bakım maliyetini ve hata yayılımını azaltır. |
| D32 | `App/Src/sensor.c:146` | medium | - | MISRA C:2012 Rule 10.4: Operands of arithmetic conversions have the same essential type category | MISRA C:2012 kuralına uygun olacak şekilde kodu düzenleyin veya resmi bir sapma (deviation) kaydı oluşturun. |
| D33 | `App/Src/crypto_util.c:30` | high | CWE-467 | suspicious usage of 'sizeof(A*)'; pointer to aggregate | sizeof(*ptr) veya sizeof(tip) kullanın; sizeof(ptr) pointer boyutunu verir. |
| D34 | `App/Src/control.c:28` | medium | CWE-481 | an assignment within an 'if' condition is bug-prone | Koşulda '==' kullanın; atama gerekiyorsa koşuldan ayırın (MISRA C 13.4). |
| D35 | `App/Src/control.c:43` | medium | CWE-484 | this statement may fall through | Her case bloğunu break ile sonlandırın; bilinçli geçişleri açıkça belgeleyin (MISRA C 16.3). |
| D36 | `App/Src/control.c:70` | high | CWE-758, CWE-1335 | shift count >= width of type | Kaydırma miktarının tip genişliğinden küçük olduğunu garanti edin (MISRA C 12.2). |
| D39 | `App/Src/sensor.c:60` | high | CWE-369 | Either the condition 'count==0U' is redundant or there is division by zero at line 60. | Bölmeden önce bölenin sıfır olmadığını kontrol edin. |
| D40 | `App/Src/protocol.c:109` | medium | CWE-770 | ISO C90 forbids variable length array 'scratch' | Değişken uzunluklu dizi (VLA) yerine sabit boyutlu tampon kullanın ve uzunluğu doğrulayın (MISRA C 18.8). |
| D41 | `App/Src/comm.c:34` | medium | CWE-366, CWE-1037 | ISR ile paylaşılan değişken volatile değil: g_tx_done | ISR ile paylaşılan değişkenleri 'volatile' olarak tanımlayın ve çok baytlı erişimleri kritik bölgeyle koruyun. |
| D43 | `App/Src/crypto_util.c:18` | medium | CWE-170 | strncpy with a bound equal to the destination size does not null-terminate the result when the source is long enough. | strncpy(d, s, sizeof d - 1); d[sizeof d - 1] = '\0'; kullanın. |
| D44 | `App/Src/crypto_util.c:8` | critical | CWE-259, CWE-321, CWE-798 | Hard-coded credential / key in 'maintenance_api_key' | Kimlik bilgilerini cihaz bazlı provisioning ve güvenli depolama (OTP/secure element) ile yönetin. |
| D45 | `App/Src/crypto_util.c:25` | medium | CWE-208 | Secret data is compared with a non constant-time function; the comparison time leaks how many bytes matched. | Sabit zamanlı karşılaştırma (ör. tüm baytları XOR ile biriktirme) kullanın. |
| D46 | `Core/Src/main.c:79` | critical | CWE-121, CWE-770 | Görev stack taşması riski: logger (512 B < 4352 B) | Görev stack boyutunu en kötü durum çağrı zinciri + %20 pay olacak şekilde artırın veya stack tüketimini azaltın; configCHECK_FOR_STACK_OVERFLOW=2 kullanın. |
| D47 | `App/Src/control.c:62` | high | CWE-362, CWE-366 | Veri yarışı (ISR ↔ görev): g_error_count | Paylaşılan veriye erişimi kritik bölge (taskENTER_CRITICAL / mutex) ile koruyun veya atomik işlemler kullanın. |
| D48 | `Core/Src/main.c:55` | high | CWE-590, CWE-762 | Uyumsuz bellek serbest bırakma: vPortFree() | Belleği ayıran aileye ait fonksiyonla serbest bırakın: free(). Projede tek bir heap (ör. yalnızca pvPortMalloc/vPortFree) kullanılması önerilir. |
| D49 | `Middlewares/Third_Party/FreeRTOS/Source/include/task.h:1` | critical | CWE-190, CWE-937, CWE-1395 | FreeRTOS-Kernel 10.4.1: CVE-2021-31571 | FreeRTOS-Kernel bileşenini düzeltilmiş bir sürüme (10.4.3) yükseltin veya ilgili yamayı uygulayın. Referans: https://nvd.nist.gov/vuln/detail/CVE-2021-31571, https://github.com/FreeRTOS/FreeRTOS-Kernel/pull/224 |
## Statik analizin kapsamı dışındaki hatalar

Örnek projeye, statik analizin doğası gereği bulamayacağı hata sınıfları da bilerek eklenmiştir (`App/Src/telemetry.c`, `DEFECT:Lxx` işaretleri). Kod dil ve kodlama kuralları açısından doğrudur; hata ancak gereksinim, zamanlama bütçesi veya görevler arası kilit protokolü bilindiğinde görülür. Bu hatalar tespit oranına **dahil edilmez**; amaç, aracın neyi kanıtlayamadığını açıkça göstermek ve hangi doğrulama yöntemiyle tamamlanması gerektiğini belirtmektir.

| ID | Gereksinim | Hata | Konum | Sonuç |
|---|---|---|---|---|
| L01 | Mantık / birim hatası (gereksinim ihlali) | Battery divider ratio applied inverted (SRS-PWR-012): measured voltage is ~1/10 of the real value | `App/Src/telemetry.c:48` | tespit edilmedi (beklenen) |
| L02 | Güvensiz veri paylaşımı | Lock-order inversion between telemetry_publish (bus -> log) and telemetry_rotate_log (log -> bus) in two tasks: deadlock | `App/Src/telemetry.c:72, App/Src/telemetry.c:91` | tespit edilmedi (beklenen) |
| L03 | Zamanlama / CPU bütçesi aşımı | Busy-wait of >= 2.8 ms inside a 1 ms periodic task at priority 6: deadline miss and starvation | `App/Src/telemetry.c:112` | tespit edilmedi (beklenen) |
| L04 | Haberleşme protokolü veri doğrulama | 16-bit sequence comparison 'seq > s_last_seq' stops accepting frames after the counter wraps | `App/Src/telemetry.c:59` | tespit edilmedi (beklenen) |

### L01 – Battery divider ratio applied inverted (SRS-PWR-012): measured voltage is ~1/10 of the real value

- **Neden statik analizle bulunamaz:** The expression (pin_mv * 47) / 147 is valid, overflow-free C; it is only wrong relative to requirement SRS-PWR-012 (V_bat = V_pin * (R1 + R2) / R2). Static analyzers check the code against language and coding rules, not against the intended physics or the requirement, and a constant ratio of 47/147 is as plausible to a tool as 147/47.
- **Bulan doğrulama yöntemi:** Requirements-based unit test (e.g. ADC raw 3333 must yield 8400 mV +- 1 %), requirement-to-test traceability (IEC 61508-3 Table A.5, EN 50716 module testing) and code review against the hardware schematic.
- **Önerilen çözüm:** return (pin_mv * DIVIDER_NUM) / DIVIDER_DEN; and cover SRS-PWR-012 with a boundary-value unit test.

### L02 – Lock-order inversion between telemetry_publish (bus -> log) and telemetry_rotate_log (log -> bus) in two tasks: deadlock

- **Neden statik analizle bulunamaz:** Each function acquires and releases its mutexes correctly on its own. The defect only exists in the combination of two call paths executed by two different tasks (telemetry_task -> telemetry_publish and logger_task -> telemetry_rotate_log) with an unlucky preemption between the two xSemaphoreTake() calls. esqa's concurrency check reports unprotected shared data, not inter-task lock-acquisition graphs; the bundled tools have no FreeRTOS lock model.
- **Bulan doğrulama yöntemi:** A project rule fixing a global lock order (documented in the design), lock-order checking in a host build with pthread mutex shims and ThreadSanitizer (detects lock-order inversion), or a model checker (e.g. CBMC/ESBMC on the task model); on target, configUSE_MUTEXES tracing with Tracealyzer/SystemView.
- **Önerilen çözüm:** Acquire s_bus_mutex before s_log_mutex in telemetry_rotate_log() as well (single global lock order).

### L03 – Busy-wait of >= 2.8 ms inside a 1 ms periodic task at priority 6: deadline miss and starvation

- **Neden statik analizle bulunamaz:** Execution time depends on the target clock, wait states, cache and the iteration count; source-level tools do not compute worst-case execution time, and an empty loop over a volatile counter is a legitimate (MISRA-compliant) delay idiom. esqa's FreeRTOS analysis checks stack sizes and API use, not CPU budgets.
- **Bulan doğrulama yöntemi:** Static WCET analysis on the binary (e.g. aiT, OTAWA), measurement on target with the DWT cycle counter, FreeRTOS run-time statistics (configGENERATE_RUN_TIME_STATS) or trace tools, and a response-time analysis of the task set.
- **Önerilen çözüm:** Block on the radio FIFO interrupt (task notification / semaphore with a timeout) instead of spinning.

### L04 – 16-bit sequence comparison 'seq > s_last_seq' stops accepting frames after the counter wraps

- **Neden statik analizle bulunamaz:** No integer overflow happens in this code: the wrap occurs at the sender, and the comparison is well defined. Whether a plain '>' is acceptable depends on the protocol (counter width, lifetime of a session), which is semantic knowledge a static analyzer does not have.
- **Bulan doğrulama yöntemi:** Protocol test with a long-running or pre-loaded counter (seq = 65534, 65535, 0, 1), fuzzing of the uplink state machine, and protocol design review (serial-number arithmetic, RFC 1982).
- **Önerilen çözüm:** Accept when (int16_t)(seq - s_last_seq) > 0, i.e. serial-number arithmetic, and test across the wrap.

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
| `App/Src/logger.c:21` | high | concurrency | `esqa:conc.task-task-race` | Veri yarışı (görev ↔ görev): s_log_lines | Doğru pozitif (ek gerçek hata) | Same root cause as D22: the log buffer is shared by four tasks without a mutex; logger_init() clears it while producer tasks may already write. |
| `App/Src/logger.c:66` | high | clang-tidy | `clang-tidy:clang-analyzer-security.insecureAPI.strcpy` | Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer | Doğru pozitif (ek gerçek hata) | Use of the banned strcpy() API (bounded only by equal buffer sizes) - policy violation, CERT STR31-C. |
| `App/Src/sensor.c:166` | high | gcc | `gcc:-Wmaybe-uninitialized` | 'result' may be used uninitialized | Doğru pozitif (ek gerçek hata) | Consequence of D07 reported by GCC at the inlined use site of sensor_calibrate(). |

Bilinen yanlış pozitif kalıpları (`backend/esqa/rules/false_positives.yaml`) otomatik olarak bastırılır ve raporda gerekçesiyle listelenir; projeye özgü yanlış pozitifler satır içi `esqa-suppress` yorumu, `esqa.yml` bastırma kuralı veya arayüzdeki triage işlemi ile denetim izi korunarak yönetilir.

> **Not:** Otomatik analiz sonuçları standartlara uygunluğu tek başına kanıtlamaz. Tespit oranı yalnızca bu örnek projedeki kasıtlı hatalar için geçerlidir; gerçek projelerde araçların kapsamı, derleme yapılandırmasına ve kodun yapısına bağlıdır.
