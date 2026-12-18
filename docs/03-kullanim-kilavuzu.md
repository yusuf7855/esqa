# Kullanım Kılavuzu

## İçindekiler

1. [Temel kavramlar](#1-temel-kavramlar)
2. [Hızlı başlangıç](#2-hızlı-başlangıç)
3. [Proje yapılandırması (`esqa.yml`)](#3-proje-yapılandırması-esqayml)
4. [Analizörler](#4-analizörler)
5. [Derleme ve bellek analizi](#5-derleme-ve-bellek-analizi)
6. [Komut satırı](#6-komut-satırı)
7. [Web arayüzü](#7-web-arayüzü)
8. [Bulgu yönetimi: triage, bastırma, sapma, yanlış pozitif](#8-bulgu-yönetimi)
9. [Kalite skoru](#9-kalite-skoru)
10. [Kalite kapısı](#10-kalite-kapısı)
11. [Raporlar](#11-raporlar)
12. [Standart uyumluluğu ve manuel inceleme](#12-standart-uyumluluğu-ve-manuel-inceleme)
13. [Sınırlamalar](#13-sınırlamalar)

---

## 1. Temel kavramlar

| Kavram | Açıklama |
|---|---|
| **Proje** | Analiz edilen firmware kaynak ağacı (yerel dizin veya git deposu) ve `esqa.yml` yapılandırması. |
| **Analiz (run)** | Bir projenin belirli bir anda (tercihen bir commit'te) tüm analizörlerle incelenmesi. Sonuç; bulgular, metrikler, skor, standart durumu ve kalite kapısı kararıdır. |
| **Bulgu (finding)** | Bir aracın raporladığı tek bir sorun: dosya, satır, açıklama, önem, güven, CWE / MISRA / CERT eşlemesi ve düzeltme önerisi. |
| **Parmak izi** | Bulgunun kalıcı kimliği: kural + dosya + fonksiyon + *normalleştirilmiş kaynak satırı* (satır numarası değil). Kod yukarı/aşağı kaydığında değişmez; triage kararları ve baseline karşılaştırması bu kimlikle yapılır. |
| **Baseline** | Karşılaştırma için kullanılan önceki analiz. Bulgular **yeni**, **mevcut** veya **düzeltilmiş** olarak işaretlenir. |
| **Kalite kapısı** | Bir analizin (genellikle bir birleştirme isteğinin) geçip geçmediğine karar veren kurallar. CI'da başarısızlık birleştirmeyi engeller. |
| **Triage** | Bir bulgu için insan kararı: *Açık, Onaylandı, Yanlış pozitif, Kabul edilen risk, Düzeltilmeyecek, Düzeltildi*. |
| **Sapma (deviation)** | MISRA anlamında gerekçeli, onaylı kural ihlali kaydı. |
| **Üçüncü taraf kod** | HAL, CMSIS, FreeRTOS, lwIP vb. Varsayılan olarak kalite bulguları raporlanmaz (skora ve kapıya girmez), fakat SBOM'a ve bilinen zafiyet analizine dahildir. |

---

## 2. Hızlı başlangıç

### Komut satırı

```bash
cd firmware/
esqa init                       # proje yapısını algılayıp esqa.yml oluşturur
esqa analyze . --format html,pdf,sarif
```

Konsolda özet, en önemli bulgular ve kalite kapısı sonucu yazılır; raporlar `.esqa/reports/` altına üretilir.
Sonuçlar yerel veritabanına kaydedilir; sonraki analiz otomatik olarak öncekiyle karşılaştırılır.

### Web arayüzü

```bash
esqa serve --host 0.0.0.0 --port 8000       # veya: docker compose up -d
```

1. **Projeler** ekranında *Proje ekle*: yerel dizin yolu veya git deposu URL'si (+ dal).
2. Üst çubuktaki **Analizi Çalıştır** düğmesi: baseline seçimi (önceki analiz, ana dalın son analizi, `origin/<ana dal>`
   ile birleşme tabanı, bir önceki commit), derleme açık/kapalı, depo projelerinde dal/commit.
3. İlerleme çubuğu analizör bazında canlı ilerler; bitince Genel Bakış sayfası açılır.

---

## 3. Proje yapılandırması (`esqa.yml`)

Dosya proje kökündedir (`esqa.yml`, `esqa.yaml`, `.esqa.yml`) ve firmware ile birlikte git'te tutulmalıdır; böylece
geliştirici, CI ve sunucu aynı kuralları kullanır. Tüm alanlar isteğe bağlıdır. Arayüzde **Ayarlar → Yapılandırma**
sekmesinden de düzenlenebilir (kaydetmeden önce doğrulanır).

Proje kimliği (adreslerde ve API'de görünen `ornek-4-kalite-mimari-hatalari` gibi ad) proje eklenirken verilen
addan, yoksa `project.name`'den, o da yoksa klasör adından türetilir. Türkçe harfler ASCII karşılığına çevrilir
("Kör test (geçici)" → `kor-test-gecici`). Eski sürümlerin Türkçe harfleri atarak türettiği kimlikle (`k-r-test`)
kayıtlı projeler o kimliği korur; aynı klasör yeniden eklense ya da CI sonucu içe aktarılsa da geçmiş bölünmez.

```yaml
project:
  name: wmu-firmware
  version: 1.4.0
  target:
    mcu: STM32F767ZI
    cpu: cortex-m7            # derleyici/clang hedef bayrakları buradan türetilir
    toolchain: arm-none-eabi  # auto | arm-none-eabi | host

sources:
  include: ["Core/**", "App/**", "Middlewares/**"]
  exclude: ["Tests/**"]
  third_party: ["Middlewares/**", "Drivers/**"]
  include_dirs: [Core/Inc, App/Inc]        # boşsa compile_commands.json'dan / otomatik
  defines: [STM32F767xx, USE_HAL_DRIVER]
  analyze_third_party: false
  module_depth: 0             # 0: dosya kökü = modül (uart.c + uart.h); N: dizin derinliği
  generated_headers:          # derleme sırasında üretilen başlıklar (Kconfig autoconf.h, sdkconfig.h, version.h)
    autoconf.h: |
      #define CONFIG_PLATFORM_X 1

build:
  command: make -j8 all       # ELF, map ve .su/.ci dosyalarını üreten komut
  compile_commands: build/compile_commands.json
  elf: build/fw.elf
  map: build/fw.map
  stack_usage_dir: build/obj

memory:
  freertos_config: Core/Inc/FreeRTOSConfig.h
  runtime_stats: test/vTaskList.txt   # isteğe bağlı: hedeften alınmış vTaskList / run-time stats
  regions: []                 # linker betiği dışındaki bellek bölgelerini elle tanımlama

thresholds:
  ccn_warning: 10
  ccn_error: 20
  function_stack_warning: 512
  task_stack_margin_pct: 20
  ram_warning_pct: 80
  flash_warning_pct: 85

analyzers:
  semgrep: true
  gitleaks: { enabled: true, options: { scan_history: true } }
  clang_tidy: { timeout_s: 1800 }

standards: [MISRA-C:2012, CERT-C, CWE, EN-50716, IEC-62443]

quality_gate:
  only_new: true
  max_new: { critical: 0, high: 0 }
  max_total: { critical: 0 }
  min_score: 60
  max_ram_pct: 90
  max_flash_pct: 90
  block_on_secrets: true
  block_on_cycles: false

suppressions:
  - rule: "misra-c2012-11.4"
    path: "Core/Src/stm32f7xx_hal_msp.c"
    reason: "Donanım yazmaç erişimi – DEV-012 sapma kaydı"
    author: "a.yilmaz"
    expires: "2027-06-30"
```

### Alan başvurusu

| Bölüm / alan | Varsayılan | Açıklama |
|---|---|---|
| `sources.include` / `exclude` | `["**"]` / `[]` | Glob kalıpları. `build/`, `Debug/`, `Release/`, `.git/`, `.esqa/` her zaman hariçtir. |
| `sources.third_party` | `[]` | Ek üçüncü taraf kalıpları. Varsayılanlar: `Middlewares/`, `Drivers/CMSIS`, `Drivers/STM32*_HAL_Driver`, `FreeRTOS/Source`, `lwip`, `mbedtls`, `third_party`, `vendor`, `external`. `esqa.yml` yoksa `esqa init`'in algıladığı dış kod dizinleri (aşağıda) de otomatik eklenir. |
| `sources.extensions` | `.c .h .cpp .hpp .cc .cxx .hh .hxx` | Analiz edilen uzantılar. |
| `sources.generated_headers` | `{}` | Gerçek derlemenin ürettiği başlıklar (`include adı: içerik`). Derleme yapılmadan analiz edilen Kconfig/ESP-IDF/Zephyr projelerinde eksik `autoconf.h` / `sdkconfig.h` çoğu dosyanın derlenmesini engeller; burada verilen içerik `.esqa/generated/include` altına yazılır ve tüm araçlarda en son include dizini olarak aranır (gerçek başlık varsa o kullanılır). Adlar göreli olmalı, `..` içeremez; toplam 1 MB. İçeriğin gerçek yapılandırmayı yansıtması kullanıcının sorumluluğundadır. |
| `build.command` | – | Analiz başında çalışan derleme komutu (`build.workdir` içinde, `build.timeout_s` süre sınırıyla). |
| `build.cflags` | `[]` | compile_commands.json yoksa analizörlere verilen ek bayraklar. |
| `memory.stack_type_size` | `4` | `sizeof(StackType_t)` – FreeRTOS görev stack'i kelime cinsinden verildiği için. |
| `memory.isr_stack_bytes` | otomatik | Ana stack (MSP) boyutu; linker sembollerinden (`_Min_Stack_Size`, `_estack`) okunur. |
| `thresholds.*` | yukarıdaki gibi | Karmaşıklık, fonksiyon uzunluğu (`nloc_warning`), parametre (`params_warning`), iç içe derinlik, tekrar (`duplication_min_tokens/lines`), stack, RAM/Flash, fan-out, global erişim eşikleri. |
| `analyzers.<ad>` | hepsi açık | `true/false` veya `{enabled, options, timeout_s}`. |
| `standards` | hepsi | Değerlendirilecek standartlar (rapor ve skor). |
| `misra.notes` | `{}` | Kural bazında proje kararları (uyum yöntemi ya da sapma izni); *Standart Kuralları* sayfasının MISRA sekmesinde gösterilir, bkz. [8.7](#87-misra-kural-kararları-misranotes). |
| `misra.recategorization` | `{}` | MISRA Compliance:2020 kural yeniden kategorilendirme planı (GRP), bkz. [8.6](#86-misra-kural-yeniden-kategorilendirme-planı-grp). |
| `components` | `[]` | SBOM'a elle eklenecek bileşenler: `{name, version, supplier, license, path, purl}`. |

### `esqa init` neyi algılar?

`esqa init` proje ağacını okuyup yorumlu bir `esqa.yml` yazar. Kesin olmayan hiçbir şeyi etkin ayar yapmaz; yalnızca
öneri olarak yorum satırına yazar:

| Algılanan | Kaynak | Sonuç |
|---|---|---|
| MCU ve CPU | CubeMX `.ioc` (`Mcu.UserName`), linker betiği adı (`STM32F407VGTX_FLASH.ld`), derleme dosyalarındaki `-DSTM32…` | `target.mcu`, `target.cpu` |
| CMSIS aygıt tanımı | MCU adı ve ağaçtaki aygıt başlıkları | `STM32F407xx`; F0/F1/F3/L1 gibi yoğunluk ekli ailelerde `STM32F103xB`. Ek türetilemiyorsa (ör. üç F103 başlığı varsa) tanım yazılmaz, elle girilmelidir. |
| `USE_HAL_DRIVER` | Ağaçta `*_hal.h` veya `*_HAL_Driver` | Yalnızca HAL varsa eklenir |
| Dış (vendored) kod | `.gitmodules`; `lib/`, `vendor/`, `deps/`, `external/` gibi dizinlerde "external library code" benzeri README ifadesi ya da bilinen paketler (CMSIS, FatFs, pico-sdk, FreeRTOS-Kernel …) | `sources.third_party`, gerekçe yorumuyla. PlatformIO'nun "project specific (private) libraries" README'si projenin kendi kodu sayılır. |
| Birden fazla hedef ailesi | Farklı ailelerin aygıt başlıkları (ör. `stm32f4xx.h` ve `stm32h7xx.h`) | `target.mcu: null` ve aile listesi; hangi hedefin analiz edileceğini kullanıcı seçer |
| Mimari başına kaynak dizinleri | Aynı dizinde üç veya daha fazla `avr/`, `stm32/`, `rp2040/` … alt dizini | Analiz edilmeyen mimariler için önerilen `exclude` listesi |
| Ana makine (host) kodu | C dosyalarının yarısında ya da en az üçünde POSIX/Linux başlıkları (`pthread.h`, `poll.h`, `linux/…`, `Python.h` …) | Aynı `exclude` önerisine eklenir; bu kod hedef derleyiciyle derlenemez |
| Derleme | `CMakeLists.txt` / `Makefile`, `.cproject`, `FreeRTOSConfig.h` | `build.command`, `compile_commands`, `memory.freertos_config` |

**Kconfig kullanan projeler (Klipper, Zephyr, ESP-IDF):** Derleme yapılmadan analiz edildiğinde `autoconf.h` eksik
kalır ve `CONFIG_…` değerlerine bağlı kodun büyük bölümü derlenemez. Analiz edilecek yapılandırmanın `autoconf.h`
içeriği `sources.generated_headers` ile verilir. Derlemenin oluşturduğu sembolik bağlantılar da aynı alanla taklit
edilebilir: Klipper'da `board/gpio.h` → `src/stm32/gpio.h` için `#include "../../../../src/stm32/gpio.h"` içeren sarmalayıcı
başlıklar kullanılır. Ayrıntılı örnek [docs/06](06-gercek-proje-degerlendirmesi.md)'da.

---

## 4. Analizörler

Analizörler bağımlılık sırasına göre ve birbirinden bağımsız olanlar **paralel** çalışır. Kurulu olmayan bir araç
analizi durdurmaz: o analizör "çalışmadı" olarak işaretlenir ve ona bağlı standart kontrolleri *değerlendirilmedi* olur.

| Analizör | Araç | Ne bulur | Seçenekler (`options`) |
|---|---|---|---|
| `build` | proje derleme komutu | ELF/map/.su/.ci üretimi, derleyici uyarıları | – |
| `cppcheck` | cppcheck | Bellek, sınır, NULL, başlatılmamış değişken, ölü kod, kullanılmayan fonksiyon | `exhaustive: true`, `extra_args: [...]`, `prune_includes: false` (etkin olmayan `#if` dallarının başlıklarını da yükler), `max_configs: N` (`-D` verilmediğinde denenecek yapılandırma sayısı; varsayılan 1), `gnu_library: false` (GCC yerleşiklerini tanıyan `--library=gnu` verilmez) |
| `misra` | cppcheck MISRA eklentisi | MISRA C:2012 kural ihlalleri (kategori ile) | – (cppcheck ile birlikte çalışır) |
| `clang_tidy` | clang-tidy | CERT, bugprone, clang static analyzer (yol duyarlı) | `checks: "-*,cert-*,..."` |
| `gcc` | GCC (hedef veya host) | Katı uyarı seti (`-Wconversion`, `-Wshadow`, `-Wcast-align` ...) | `strict`, `extra_warnings`, `cxx` |
| `gcc_analyzer` | GCC `-fanalyzer` | Yol duyarlı: use-after-free, double free, sızıntı, NULL, taşma | – |
| `semgrep` | semgrep + esqa kural seti | Güvensiz desenler, protokol uzunluk alanı doğrulaması (alınan çerçeve parametresi `const uint8_t *pkt` ya da `const uint8_t pkt[]` biçiminde olabilir), zayıf kripto/rastgele, format dizgisi, koda gömülü parola ve kripto anahtarı dizisi (`aes_key`, `hmac_key` …) | `extra_configs: [kurallar/]` |
| `gitleaks` | gitleaks | Parola, anahtar, token (kaynak ve isteğe bağlı git geçmişi). C/C++ dosyalarında genel (`generic-*`) kuralın yakaladığı değer bir dizgi değil de C tanımlayıcısıysa (ör. `CRYP->K1LR = KeyInit->CRYP_Key1Left`) eşleşme elenir ve `filtered_identifier_matches` metriğinde sayılır | `scan_history: true` |
| `complexity` | lizard | Döngüsel karmaşıklık, uzunluk, parametre, iç içe derinlik | – (eşikler `thresholds`) |
| `duplication` | esqa (token tabanlı) | Kopyala-yapıştır kod blokları (tanımlayıcısı değiştirilmiş kopyalar dahil); veri/yapılandırma tablosu tekrarları ayrı, *info* önemde raporlanır ve tekrar yüzdesine katılmaz | `min_tokens` (vars. 100), `min_lines` (vars. 10), `normalize` |
| `architecture` | esqa + libclang | Çağrı grafiği, modül bağımlılığı, döngüsel bağımlılık, global değişkenler, kullanılmayan fonksiyon, özyineleme, fan-out | `entry_points: [regex]` |
| `insecure_api` | esqa | `gets`, `strcpy`, `sprintf`, `strtok`, `atoi` ... (CERT MSC24-C / STR07-C); `_FORTIFY_SOURCE` başlıklarının ürettiği `__builtin___strcpy_chk` gibi yerleşikler ve `__builtin_memcpy` kütüphane adıyla eşlenir | `banned: {fonksiyon: alternatif}` |
| `concurrency` | esqa | ISR ↔ görev ve görev ↔ görev paylaşılan veri, `volatile` eksikliği, kritik bölge dışı erişim. Yalnız başlatma fonksiyonlarında (`xxxInit`, `xxx_init`, `setup` ve yalnız bunlardan çağrılan yardımcılar) yazılan değişkenler, yazma görev oluşturma ile sıralıysa görev ↔ görev yarışı sayılmaz: `xTaskCreate` öncesi yazılanlar yeni görevden önce gerçekleşir. Sıralı sayılması için başlatma ya zamanlayıcıdan önce (`main`) çalışmalı ya da onu çağıran görev, değişkene erişen diğer görevleri (doğrudan ya da oluşturduğu görevler üzerinden) oluşturmuş olmalıdır. Başlatma fonksiyonu başka yerde oluşturulmuş görevler çalışırken bir görevden çağrılıyorsa (örn. `logger_init()` en düşük öncelikli görevin içinde; kontrolcü değişiminde `controllerInit()`) yazma çalışma zamanı yazmasıdır ve bulgu mesajı bunu belirtir. Oluşturma yeri işlev işaretçisi arkasında kaldığı için oluşturucusu bilinmeyen görevler tek başına yarış doğurmaz. Oluşturma ağacı `task_created_by` ve `boot_tasks`, sıralı başlatma değişkenleri `init_only_shared` metriğinde listelenir. RTOS görevi olmayan (çıplak donanım) projelerde `main()` ana döngüsü kesmelerin böldüğü tek iş parçacığı sayılır: kesmede yazılan bir değişkene ana döngüde kritik bölge (`__disable_irq()` … `__enable_irq()`) olmadan oku-değiştir-yaz "Veri yarışı (ISR ↔ ana döngü)" olarak raporlanır; `main()`'in başlatma yardımcıları (`xxx_init`) kesmeler açılmadan çalıştığı için sayılmaz (`superloop: false` ile kapatılır) | `isr_patterns`, `task_entries`, `init_functions`, `init_phase`, `superloop` |
| `memory` | esqa (ELF + map + linker betiği) | RAM/Flash kullanımı, bölge/bölüm/modül/sembol dağılımı, heap/stack ayrımı; linker betiğindeki `LENGTH = 0` yer tutucu bölgeler listelenmez (adları notta) | – |
| `stack` | esqa (`.su`/`.ci` + çağrı grafiği) | Fonksiyon başına ve en kötü yol stack kullanımı, özyineleme / dolaylı çağrı uyarıları. En kötü yol iki kez hesaplanır: normal çalışma ve hata/assert işleyicileri dahil (bkz. bölüm 5) | `optimization`, `external_stack`, `fault_handlers`, `default_fault_handlers` |
| `freertos` | esqa | Görevler, stack boyutları ve marjları, öncelikler, heap şeması, CPU yükü (runtime stats ile) | `context_overhead`, `cpu_load_warning_pct` |
| `sbom` | esqa | Üçüncü taraf bileşenler (FreeRTOS, CMSIS, HAL, lwIP, mbedTLS, FatFs, cJSON, TinyUSB) + araç zinciri, CycloneDX 1.5 | `include_toolchain` |
| `dependency_vulns` | esqa çevrimdışı veritabanı (+ OSV.dev) | Bileşen sürümlerine göre bilinen CVE'ler, port koşulları | `extra_db`, `ignore`, `online` |
| `sarif_import` | dış araçların SARIF 2.1.0 çıktısı | CodeQL, Polyspace, Coverity, Helix QAC, PC-lint Plus vb. sonuçlarını esqa bulgularına katar (bkz. 4.1). SARIF dosyası verilmezse çalışmaz | `files: [yol veya glob]`, `base_dir`, `min_severity`, `exclude_rules` |

Analizör sonuçları birleştirilir: aynı hatayı birden fazla araç raporlarsa tek bulgu olur ("ayrıca raporlayan"
listesiyle) ve güven derecesi yükselir.

**Araç argümanları izin listesine tabidir.** `esqa.yml` analiz edilen depoda durduğu için push yetkisi olan herkes
onu değiştirebilir. Bu nedenle `gcc.extra_warnings` yalnızca uyarı seçeneklerini (`-W…`, `-Wno-…`, `-pedantic`;
`-Wl,`/`-Wa,`/`-Wp,` hariç), `cppcheck.extra_args` yalnızca analiz ayarlarını (`--enable=`, `--suppress=`,
`--std=`, `--platform=`, `--library=`, `-D`, `-U`, `-I` ...) ve cppcheck ile gelen eklentileri adıyla (`--addon=cert`,
`threadsafety`, `y2038`, `naming`, `findcasts`, `misc`) kabul eder. `-fplugin=`, `-wrapper`, `-specs=`,
`--addon=betik.py` gibi kod yükleyen/çalıştıran argümanlar uygulanmaz ve araç tablosunda not olarak gösterilir.

### 4.1 Harici araç sonuçları: CodeQL ve SARIF

esqa CodeQL'i kendisi çalıştırmaz, çünkü:

* C/C++ için CodeQL veritabanı, gerçek derlemenin izlenmesiyle oluşturulur (`codeql database create --command "make"`). Bu adım projenin kendi CI işinde, kendi araç zinciriyle yapılmalıdır.
* CodeQL lisansı yalnızca açık kaynak ve akademik kodda ücretsiz kullanıma izin verir. Kapalı kaynak firmware için GitHub Advanced Security lisansı gerekir.

Bunun yerine CodeQL'in (veya SARIF üreten başka bir aracın) çıktısı içe aktarılır. Bulgular esqa'nın diğer
bulgularıyla aynı tabloda, kaynak görüntüleyicide, kalite kapısında ve raporlarda yer alır.

```yaml
analyzers:
  sarif_import:
    options:
      files: [build/codeql/*.sarif, reports/pclint.sarif]   # proje köküne göre; glob kullanılabilir
      base_dir: firmware          # SARIF'teki göreli yollar bu dizine göredir (varsayılan: proje kökü)
      min_severity: low           # bunun altındaki sonuçlar alınmaz
      exclude_rules: ["cpp/poorly-documented-function", "codeql:cpp/commented-out-code"]
```

Komut satırından: `esqa analyze . --sarif codeql.sarif` veya `esqa ci --sarif codeql.sarif` (tekrarlanabilir).
`esqa.yml`'deki yollar proje kökünün dışına çıkamaz, çünkü sunucu kipinde bu dosya depoyla gelir ve güvenilmezdir.
Komut satırında verilen dosya ise her yerde olabilir.

**Eşleme:**

| SARIF | esqa |
|---|---|
| `properties.security-severity` (CVSS) | ≥ 9,0 kritik, ≥ 7,0 yüksek, ≥ 4,0 orta, > 0 düşük |
| yoksa `level` (sonuç, yoksa kuralın `defaultConfiguration`) | `error` yüksek, `warning` orta, `note` düşük, `none` bilgi |
| yoksa CodeQL `problem.severity` | `error` yüksek, `warning` orta, `recommendation` düşük |
| etiket `external/cwe/cwe-787`, `taxa` | CWE listesi; CWE'den bulgu türü (`buffer-overflow`, `null-dereference` …) ve kategori |
| etiket `external/cert/id/str31-c`, `external/misra/id/rule-8-9` | CERT C `STR31-C`, MISRA C:2012 `Rule 8.9` |
| `properties.precision` | güven (`very-high`/`high` yüksek, `medium` orta, `low` düşük) |
| kuralın `help` metnindeki "Recommendation" bölümü | önerilen çözüm |
| `relatedLocations`, ilk `codeFlow` | ilgili konumlar (veri akışı adımları, en çok 20) |
| `suppressions` (kabul edilmiş), `baselineState: absent` | alınmaz, sayısı notta |

Araç adı bulgunun aracı olur (`codeql`, `pc-lint-plus`), kural kimliği `codeql:cpp/unbounded-write` biçimindedir.
Bulgu türü CWE'den belirlendiği için CodeQL'in bir taşma uyarısı, aynı satırdaki cppcheck veya GCC bulgusuyla tek
bulguda birleşir ("ayrıca raporlayan" listesi). `logicalLocations` varsa fonksiyon adı oradan alınır.

**GCC ve cppcheck SARIF'i.** esqa'nın kendi de çalıştırdığı iki aracın SARIF çıktısı, yerel analizörle aynı şekilde
yorumlanır. Böylece gerçek çapraz derlemenin uyarıları kendi bayraklarıyla içe aktarılabilir:

* GCC 13+ `-fdiagnostics-format=sarif-file` (sürücü adı `GNU C11`, `GNU C++17` …) → araç `gcc` / `gcc-analyzer`,
  kural `gcc:-Wuse-after-free`. Önem, tür ve CWE esqa'nın GCC bilgi tabanından gelir; GCC her tanılamaya `warning`
  dediği için SARIF düzeyi kullanılmaz.
* cppcheck `--output-format=sarif` → araç `cppcheck` (MISRA kuralları `cppcheck-misra`) ve cppcheck bilgi tabanı.

Aynı tanılama hem yerel `gcc` analizöründen hem SARIF'ten gelirse tek bulgu olur. "Ayrıca raporlayan" listesinde
kaynak ayrıca gösterilir, örneğin `gcc:-Wuse-after-free (sarif_import)`. Örnek firmware'in `arm-none-eabi-gcc 13.2
-fanalyzer` SARIF'i ile doğrulandı: 18 sonuç 16 bulguya eşlendi (iki çift kendi içinde birleşti). Yerel gcc
analiziyle birlikte çalıştırıldığında toplam 38 bulgu, yani yerel sonuçla aynı sayı; yinelenen bulgu yok.

**Yollar.** `uriBaseId` zinciri `originalUriBaseIds` üzerinden çözülür. CI çalıştırıcısında (`/home/runner/work/…`)
ya da Windows makinesinde (`C:\…`) üretilmiş mutlak yollar, proje içinde var olan en uzun son ekle eşleştirilir.
Proje dışındaki dosyalara (sistem başlıkları) ait sonuçlar alınmaz ve sayıları notta yazar.

**Güncellik.** SARIF içindeki `versionControlProvenance.revisionId`, analiz edilen commit'ten farklıysa sonuçlar
yine alınır. Ancak araç tablosuna "başka bir commit için üretilmiş; satır numaraları kaymış olabilir" notu düşülür.
`executionSuccessful: false` ve aracın hata bildirimleri de not olarak gösterilir.

**Kalite kapısı.** Baseline analizinde çalışmamış bir analizörün bulguları yeni sayılmaz; durumları
*karşılaştırılmadı* olur (bkz. bölüm 10). Bu, MR hattında CodeQL çalışıp baseline'da (`git:` merge-base worktree'si)
çalışmadığı durumu kapsar. Böyle durumlarda CodeQL bulguları için mutlak sınır koymak üzere `max_total` kullanın.

---

## 5. Derleme ve bellek analizi

Bellek ve stack analizinin doğru olması için firmware'in **gerçekten derlenmesi** gerekir:

1. **Derleme bayrakları** (GCC/ARM GCC):
   * `-fstack-usage -fcallgraph-info=su` → her nesne dosyası için `.su` (fonksiyon stack'i) ve `.ci` (çağrı grafiği)
   * `-Wl,-Map=build/fw.map,--cref` → bellek haritası
2. `esqa.yml` → `build.command`, `build.elf`, `build.map`, `build.stack_usage_dir`.
3. **compile_commands.json** önerilir (Make için `bear -- make`, CMake için `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`);
   clang-tidy, cppcheck ve kod modeli derleyicinin gördüğü include/define'larla çalışır. Veritabanında olmayan
   kaynak dosyalar (ör. Kconfig'de kapalı sürücüler) da analiz edilir; bunlara veritabanındaki tüm include
   dizinleri (üretilen `autoconf.h` gibi başlıklar dahil) ve **her** derlenen birimde ortak olan tanımlar ve hedef
   bayrakları (`-mcpu`, `-DSTM32F40_41xxx`, `-std`) verilir. Dosyaya özgü değerler aktarılmaz. Bu dosyalardaki
   bulgular gizlenmez ve skora girer, ancak *derlemede yok* olarak işaretlenir (JSON'da `extra.not_in_build`,
   arayüzde bulgu ayrıntısında etiket, Markdown özetinde sayı ve tabloda not): analiz edilen firmware'e girmeyen
   koddadırlar ve triage'da buna göre değerlendirilmelidir.

Derleme komutu verilmezse esqa, bilinen bayraklarla kendi kopyasında `.su/.ci` dosyalarını üretmeye çalışır
(`stack` analizörü, yalnız derlenebilen dosyalar için), ELF yoksa RAM/Flash raporlanmaz.

**FreeRTOS görev stack analizi:** `xTaskCreate` / `xTaskCreateStatic` çağrılarından görev giriş fonksiyonu, stack
boyutu (kelime × `stack_type_size`) ve önceliği okunur; giriş fonksiyonundan başlayan en kötü çağrı yolunun stack
kullanımı + bağlam saklama payı (`context_overhead`, FPU'lu çekirdekte 200 B) ile karşılaştırılır. Durumlar:
*yeterli*, *düşük marj* (marj < `task_stack_margin_pct`), *taşma*, *bilinmiyor* (dolaylı çağrı / eksik veri),
*sınırsız* (özyineleme).

Görev oluşturma çağrısını saran proje makroları (ör. `STATIC_MEM_TASK_CREATE(NAME, FN, ...)`; stack derinliğini
`osSys_ ## NAME ## StackDepth` gibi `##` ile üretilmiş bir değişkende tutar) genişletilerek çözümlenir; bu görevler
tabloda "makro genişletilerek çözümlendi" notuyla gösterilir. Görev adı bir makroysa (`#define X_TASK_NAME "X"`)
dizgi değeri kullanılır. Derleme modelinde bulunmayan (ayrıştırılamayan) dosyalardaki görevler metinsel olarak
eklenir; bu metinsel keşif `#ifdef` koşullarını değerlendirmez.

**FreeRTOS port ve heap seçimi:** Projeye kopyalanmış bir FreeRTOS çekirdeği genellikle tüm portları (GCC/IAR/Keil,
ARM_CM0 … ARM_CM85, MPU varyantları) ve beş heap uygulamasını birlikte taşır; derlemeye bunlardan yalnız biri girer.
Kullanılmayanlar analize girerse çağrı grafiğine ve ISR/stack tablolarına yinelenen tanımlar (`PendSV_Handler`,
`pvPortMalloc`) eklenir. esqa kullanılan portu `compile_commands.json`'daki dosyalardan veya include yolundaki
`.../portable/<derleyici>/<port>` dizininden, heap'i derlenen `heap_N.c`'den, çekirdek dışındaki derleme
tanımlarından (Makefile, Kbuild, CMakeLists.txt, `*.mk`, Eclipse/Keil/IAR proje dosyaları; yorum satırları hariç)
veya ağaçtaki tek `heap_N.c`'den belirler. Diğer `portable/` dosyaları analiz dışı bırakılır ve FreeRTOS satırına
"kullanılan port …, heap …; N kullanılmayan port/heap dosyası analiz dışı" notu düşülür. Kanıt yoksa hiçbir dosya
çıkarılmaz ve heap şeması *belirlenemedi* olarak gösterilir. Bilinen zafiyetlerin port koşulları da bu seçime göre
değerlendirilir.

**FreeRTOS heap bütçesi** (`esqa:rtos.heap-budget`): yalnız heap'ten oluşturulan görevlerin (`xTaskCreate`,
CMSIS `osThreadNew`/`osThreadDef`) stack + TCB toplamı `configTOTAL_HEAP_SIZE` ile karşılaştırılır.
`xTaskCreateStatic` görevleri ("statik") heap kullanmaz. `configSUPPORT_STATIC_ALLOCATION == 1` iken boşta (idle) ve
zamanlayıcı görevleri de `vApplicationGet…TaskMemory` belleğini kullandığı için toplama katılmaz. Kuyruk, semafor ve
`pvPortMalloc` kullanımları da aynı bütçeden düştüğü için tahmin bir alt sınırdır; koşullu oluşturulan görevler
(ör. takılı olmayan bir kartın sürücüsü) dahil edildiği için ise üst sınır olabilir. Kesin değer için hedefte
`xPortGetMinimumEverFreeHeapSize()` ölçün.

**Hata işleyici yolları:** `assertFail`, `assert_failed`, `Error_Handler`, `vAssertCalled`, `__assert_func`, `abort`,
`*panic`, `*fault_handler` gibi sıfırlama/durdurma ile biten işleyicilere giden çağrılar normal çalışmanın parçası
değildir; ancak FreeRTOS'ta `configASSERT` neredeyse her çekirdek fonksiyonundan böyle bir işleyiciye dallanır. esqa en
kötü yolu bu çağrılar hariç (normal çalışma, görev durumunu belirler) ve dahil olarak ayrı hesaplar. İşleyici yolu
görev stack'ini aşıyorsa `esqa:rtos.task-stack-fault-path` (orta) raporlanır: bir doğrulama en derin noktada
tetiklenirse işleyicinin kendisi stack'i taşırıp hata kaydını bozabilir. Projeye özgü işleyiciler
`analyzers.stack.options.fault_handlers` (düzenli ifade listesi) ile eklenir; varsayılan liste
`default_fault_handlers: false` ile kapatılır.

**Kesme (ISR) yığını:** Adı `_IRQHandler` / `_Handler` ile biten fonksiyonlar (Reset_Handler hariç) kesme işleyicisi
kabul edilir. Raporda tek bir işleyicinin en kötü yığını ve iç içe kesmeler için kaba bir üst sınır (tüm işleyicilerin
toplamı) verilir; NVIC öncelikleri statik olarak bilinmediği için gerçek üst sınır, öncelik seviyesi başına en büyük
işleyicilerin toplamıdır ve elle daraltılmalıdır. Aynı adın birden fazla tanımı (yapılandırmaya göre seçilen alternatif
sürücüler) tek vektör sayılır; en büyük tanım kullanılır ve diğer tanımlar listelenir.

**CPU zamanlama değerlendirmesi:** Statik analiz WCET hesaplamaz. esqa; karmaşıklık, en kötü çağrı derinliği,
görev öncelikleri ve (sağlanmışsa) hedeften alınan `vTaskGetRunTimeStats` çıktısıyla görev başına CPU yükünü gösterir
ve `cpu_load_warning_pct` aşılırsa uyarır. Kesin zamanlama garantisi için ölçüm veya WCET aracı gerekir.

---

## 6. Komut satırı

Genel seçenek: `--db <URL>` (varsayılan: `$ESQA_DB_URL` veya yerel SQLite).

| Komut | Amaç | Örnek |
|---|---|---|
| `esqa init [yol]` | Proje yapısını algılayıp `esqa.yml` üretir (`--force` üzerine yazar) | `esqa init .` |
| `esqa doctor` | Kurulu araçları ve sürümlerini gösterir | `esqa doctor` |
| `esqa analyze [yol]` | Analiz + rapor + kalite kapısı (çıkış kodu) | `esqa analyze . -f html,sarif --baseline git:origin/main` |
| `esqa ci [yol]` | CI için: sağlayıcıyı algılar, baseline seçer, sabit adlı raporlar, MR/PR yorumu | `esqa ci . -o esqa-reports` |
| `esqa report <run>` | Kayıtlı analizden rapor üretir | `esqa report 20261209-083001-1289b1 -f pdf` |
| `esqa gate <run>` | Kayıtlı analiz için kalite kapısı | `esqa gate fw:latest` |
| `esqa compare <base> <head>` | İki analizi karşılaştırır (yeni / düzeltilen) | `esqa compare r1 r2 --top 30` |
| `esqa serve` | Web arayüzü + REST API | `esqa serve --host 0.0.0.0` |
| `esqa install-hook [yol]` | git kancası: `post-commit` (her commit'te analiz) veya `pre-push` (yeni kritik/yüksek bulguda push engeli) | `esqa install-hook --type pre-push` |
| `esqa triage <proje> <parmak izi> <durum>` | Triage kararı (`--comment` zorunlu: yanlış pozitif / kabul edilen risk / düzeltilmeyecek) | `esqa triage fw 3f2a… false_positive --comment "..."` |
| `esqa projects list|add|remove` | Kayıtlı projeler | `esqa projects add ./fw --repo https://... --branch main` |
| `esqa runs <proje>` | Analiz geçmişi | `esqa runs fw --limit 20` |
| `esqa evaluate [yol]` | `expected_findings.yaml`'a göre doğruluk ölçümü | `esqa evaluate samples/demo-firmware --out rapor.md` |

`<run>` olarak şunlar verilebilir: çalıştırma kimliği (`20261209-083001-1289b1`), `<proje>:latest` (projenin son
tamamlanmış analizi), `latest` (veritabanında yalnızca bir proje varsa) veya bir `*.esqa.json` rapor dosyası.

**Çıkış kodları:** `0` geçti · `1` kalite kapısı başarısız · `2` hata (analiz hatası, bulunamayan çalıştırma, geçersiz
argüman, gerekçesiz triage kararı). CI betiklerinde `1` ile `2` ayrı ele alınmalıdır: `2` bir yapılandırma/altyapı
sorunudur, kod kalitesi kararı değildir.

### `analyze` seçenekleri

| Seçenek | Açıklama |
|---|---|
| `-f, --format` | `json, html, pdf, sarif, gitlab, junit, cyclonedx, csv, md, all` |
| `-o, --out` | Rapor dizini (varsayılan `<proje>/.esqa/reports`) |
| `--baseline` | `auto` (aynı dalın / ana dalın son analizi), `none`, `<run-id>`, `<run.json>`, `branch:<dal>`, `git:<ref>` |
| `--only`, `--skip` | Analizör alt kümesi (virgülle) |
| `--no-build` | `build.command` çalıştırılmaz |
| `--sarif <dosya>` | Harici aracın (CodeQL vb.) SARIF sonucunu bulgulara katar; tekrarlanabilir (bkz. 4.1) |
| `-j, --jobs` | Paralel iş sayısı |
| `--no-store` | Sonuç veritabanına yazılmaz |
| `--no-fail` | Kapı başarısız olsa da çıkış kodu 0 |
| `--upload <URL>` / `--token` | Sonucu merkezi esqa sunucusuna gönderir (CI → sunucu) |
| `--server <URL>` | `branch:<dal>` baseline'ını sunucudan alır |
| `--json-summary <dosya>` | Özet + kapı sonucunu makine okunur yazar |

**`git:<ref>` baseline:** `<ref>` ile mevcut HEAD'in birleşme tabanı (merge-base) geçici bir git worktree'de **aynı
yapılandırmayla** analiz edilir ve sonuç `.esqa/baselines/` altında önbelleğe alınır. Birleştirme isteklerinde "bu
dalın getirdiği yeni bulgular" için en doğru yöntemdir.

---

## 7. Web arayüzü

Her ekranın, göstergenin ve kontrolün ayrıntılı anlatımı (ne gösterir, nasıl hesaplanır, neden var, kötüyse ne
yapılır) ve bütün bulgu türlerinin kataloğu [08 – Arayüz ve kontroller rehberi](08-arayuz-ve-kontroller-rehberi.md)'ndedir.

**Proje ekleme ve ilk analiz.** *Projeler → Proje ekle* iki yol sunar: sunucudaki bir dizin ya da bir git deposu.
Git deposunda adres ve dal önce `git ls-remote` ile denetlenir. *Ekledikten sonra analizi başlat* seçiliyse
klonlama ilk analizin *Hazırlık* adımında yapılır (API: `POST /api/projects` gövdesinde `defer_clone: true`).
Klonlanan depoda derleme varsayılan olarak kapalıdır, çünkü derleme komutu depodan gelir ve sunucuda kod çalıştırır.
Projeye verilen ad, sonraki analizlerde `esqa.yml`'deki adla değiştirilmez.

**Analiz ilerleme paneli.** Çalışan analiz proje sayfalarının üstünde gösterilir:

* genel yüzde, geçen ve kabaca kalan süre;
* beş aşama: hazırlık, analizörler, birleştirme, uyumluluk ve skor, kayıt;
* her analizörün durumu (sırada / çalışıyor / bitti, bulgu sayısı ve süresiyle / hata / araç kurulu değil);
* sunucunun son 15 mesajı;
* durdurma düğmesi.

Veriler `GET /api/runs/{id}/events` olay akışından gelir. Her olay `steps`, `recent` ve `elapsed_s` alanlarını
taşır; sayfa analiz ortasında açılsa da tam durum görünür. Ayrıntı: [08 §1.2](08-arayuz-ve-kontroller-rehberi.md#12-analiz-ilerleme-paneli).

Sol menüdeki sayfalar ve içerikleri:

| Sayfa | İçerik |
|---|---|
| **Genel Bakış** | Kalite skoru ve harf notu, önceki analize göre değişim (KPI kartları: açık bulgu, kritik güvenlik, MISRA, derleyici uyarısı, ölü kod, tekrar, karmaşıklık), skor eğilimi, önem dağılımı, kategori dağılımı, RAM/Flash kullanım göstergeleri, standart durum listesi, en önemli bulgular, kalite kapısı kartı |
| **Kod Kalitesi** | MISRA C:2012 ihlalleri (kural bazında), derleyici uyarıları (GCC seçeneği bazında), clang-tidy denetimleri; sekmeler: karmaşıklık (CCN dağılımı, en karmaşık fonksiyonlar), kod tekrarı (tüm blok sayısı; en büyük 500 blok listelenir, önce kod klonları), ölü kod (türe göre aktif bulgular, hiç çağrılmayan fonksiyonlar; kullanılmayan `#include` bilgi amaçlıdır, sayıma ve skora girmez), kalite bulguları |
| **Mimari** | Modül bağımlılık grafiği (döngüler vurgulu), çağrı grafiği (fonksiyon odaklı, derinlik seçimli), global değişkenler ve erişen fonksiyonlar, mimari bulgular |
| **Bellek Analizi** | Bellek bölgeleri (RAM/Flash/CCM/DTCM ...), modül bazında RAM/Flash, FreeRTOS görevleri (ayrılan/gerekli stack, kullanım, durum, en derin çağrı zinciri; gerekçeli bastırılmış ya da triage ile kapatılmış taşmalar *kapatıldı* olarak ayrı sayılır), kesme (ISR) stack üst sınırı, `FreeRTOSConfig.h` özeti (sürüm, kullanılan port ve heap şeması ile kaynağı), fonksiyon stack kullanımı ve en kötü yol, en büyük semboller, bölümler |
| **Güvenlik** | CWE dağılımı, bulgu türleri, güvensiz API kullanımı, protokol doğrulama, eşzamanlılık, bağımlılık zafiyetleri, SBOM, gizli bilgiler, IEC 62443 kontrolleri |
| **Standartlar** | Her standardın durumu (*uyumlu / kısmi / uyumsuz / değerlendirilmedi*), kontrol listesi (geçti / başarısız / uyarı / manuel / değerlendirilmedi / uygulanamaz), kanıt metni, ilgili bulgular, manuel inceleme formu, MISRA uyum matrisi |
| **Bulgular** | Tüm bulgular: önem, kategori, araç, tür, dosya, CWE, standart, baseline durumu, triage durumuna göre filtre ve arama; filtreler URL'de saklanır (paylaşılabilir bağlantı). Satıra tıklayınca ayrıntı paneli: kod parçası, kanıt (yöntem, güven gerekçesi, bulguyu yeniden üreten komut; §8.1a), öneri, ilişkili konumlar, ayrıca raporlayan araçlar, triage formu ve geçmişi |
| **Kaynak Kod** | Dosya ağacı (bulgu sayılarıyla) ve sözdizimi renklendirmeli kaynak; bulgular satır içinde gösterilir |
| **Geçmiş** | Skor ve bulgu eğilimleri, analiz listesi (commit, dal, tetikleyici, kapı), iki analizi karşılaştırma (yeni / düzeltilen bulgular, metrik farkları) |
| **Raporlar** | PDF / HTML / JSON / SARIF / GitLab / JUnit / CycloneDX / CSV indirme, CI şablonları, komut satırı örnekleri |
| **Ayarlar** | Proje bilgileri, webhook URL'si, API anahtarı, `esqa.yml` düzenleyici, kurulu araçlar ve sürümleri |

Önem dereceleri her yerde renk **ve** metinle gösterilir (renk körlüğü erişilebilirliği): Kritik, Yüksek, Orta,
Düşük, Bilgi. KPI kartlarında sığmayan alt satırların tamamı fare üzerine gelince görünür.

### Ekran görüntüleri

Görüntülerin çoğu Crazyflie (`bitcraze/crazyflie-firmware`, commit `2231bbf`) analizinden alınmıştır; proje
derlenmeden (`--no-build`) analiz edildiği için RAM/Flash göstergeleri boştur (ayrıntı: [06](06-gercek-proje-degerlendirmesi.md)).
Bellek ve kaynak kod görüntüleri, derlenen örnek projeden (`samples/demo-firmware`) alınmıştır.

**Genel Bakış**: skor ve alt skorlar, eğilim, önem dağılımı, standart durumu. Eğilim grafiğindeki noktalar aynı commit'in, esqa geliştirilirken yapılan ardışık analizleridir; değişim kodun değil analizörlerin değişimidir.

![Genel Bakış](img/overview.png)

**Kod Kalitesi**: MISRA kuralları, derleyici uyarıları, clang-tidy; karmaşıklık / tekrar / ölü kod sekmeleri.

![Kod Kalitesi](img/quality.png)

**Mimari**: modül bağımlılık grafiği, döngüsel bağımlılıklar, kararlılık (Ca/Ce/I) tablosu.

![Mimari](img/architecture.png)

**Bellek Analizi** (örnek proje): bölge doluluğu, modül bazında RAM/Flash, FreeRTOS görev stack'leri ve yapılandırması.

![Bellek Analizi](img/memory.png)

**Güvenlik**: CWE dağılımı, zafiyet türleri, güvensiz fonksiyonlar, protokol girdi doğrulama.

![Güvenlik](img/security.png)

**Standartlar**: standart bazında durum, kontrol listesi, MISRA kural matrisi ve uygunluk uyarısı.

![Standartlar](img/standards.png)

**Bulgular**: birleştirilmiş bulgu listesi, filtreler ve araç bazında sayılar.

![Bulgular](img/findings.png)

**Kaynak Kod** (örnek proje): bulgular ilgili satırın altında, araç ve kural kimliğiyle.

![Kaynak Kod](img/source.png)

---

## 8. Bulgu yönetimi

### 8.1 Önem ve güven

| Önem | Anlam (örnek) |
|---|---|
| **Kritik** | Sömürülebilir bellek bozulması, bilinen kritik CVE, sabit anahtar, kesin stack taşması |
| **Yüksek** | Use-after-free, NULL erişimi, tamsayı taşması, yarış durumu, güvensiz fonksiyon |
| **Orta** | MISRA Required ihlali, şüpheli dönüşüm, yüksek karmaşıklık, düşük stack marjı |
| **Düşük** | Advisory kurallar, stil, küçük bakım sorunları |
| **Bilgi** | Bilgilendirme; ör. bu yapılandırmada uygulanamayan CVE |

**Güven** (yüksek/orta/düşük) aracın kesinliğini gösterir; birden fazla aracın doğruladığı bulgular yüksek güvenlidir.
Skor hesabında düşük güvenli bulgular daha az ağırlık taşır.

### 8.1a Kanıt: bulgu neden var, nasıl doğrulanır

Web arayüzünde bir bulguya tıklayınca açılan panelin **Kanıt** bölümü, bulgunun bir mühendise gösterilebilmesi için
gereken her şeyi tek yerde toplar:

| Başlık | İçerik |
|---|---|
| **Neden önemli** | Hata türünün gömülü sistemdeki sonucu (ör. NULL erişimi Cortex-M'de HardFault) |
| **Nasıl bulundu** | Bulguyu üreten aracın yöntemi: derleyici uyarısı, yol duyarlı sembolik yürütme (GCC `-fanalyzer`, Clang Static Analyzer), değer akışı (cppcheck), desen (Semgrep), esqa'nın kendi çağrı grafiği analizleri |
| **Güven gerekçesi** | Güven derecesinin nedeni: bağımsız araçların aynı satırda aynı hatayı bulması, aracın gösterdiği yürütme yolunun adım sayısı, sezgisel uyarılar, "derlemede yok" ve üçüncü taraf durumları |
| **Kendiniz doğrulayın** | Bulguyu üreten aracın analizde çalıştırılan komutunun tek dosyalık, okunabilir çıktılı biçimi ve çıktıda ne görüleceği. Bulguyu doğrulayan ikinci araçların komutları da listelenir. |
| **Aracın özgün mesajı** | Aracın kendi metni (birleştirilen araçlarınki dahil), esqa tarafından değiştirilmeden |

Komut, analiz sırasında `core/utils.run_cmd` ile gerçekten çalıştırılan komuttan türetilir: proje kökü göreli
yapılır, makine çıktısı bayrakları (`--xml`, `-fdiagnostics-format=json`, rapor dosyaları) çıkarılır, esqa'nın geçici
dosyaları gerçek karşılıklarıyla değiştirilir (cppcheck include katmanı → gerçek dizin, üretilen MISRA eklenti
dosyası → cppcheck'in `misra` eklentisi). Proje kök dizininde çalıştırılır.

* **Başlık dosyasındaki bulgular:** Dosya başına çalışan araçlar başlığı tek başına analiz etmez; komut, başlığı
  (doğrudan veya başka başlıklar üzerinden) içeren ve analizde gerçekten çalıştırılmış bir kaynak dosyayı hedefler.
  Panel bunu belirtir.
* **Tüm programa bakan MISRA kuralları** (2.3, 2.4, 2.5, 5.6–5.9, 8.5–8.7): cppcheck bunları tüm çeviri
  birimlerini birlikte değerlendirerek verir; komut analizdeki bütün dosyaları içerir.
* **esqa'nın kendi analizörleri** (eşzamanlılık, stack, FreeRTOS, mimari, bağımlılık açıkları …): komut
  `esqa analyze . --only <analizör ve okuduğu analizörler> --no-store --no-fail -f md -o /tmp/esqa-kanit` olur;
  bulgu Markdown raporunun tablosunda aynı dosya ve satırla yer alır. Bulgunun dayandığı konumlar (ör. bir yarışta
  her bağlamın erişim noktası) "Yürütme yolu / ilgili konumlar" listesindedir.
* Analizde çalıştırılan hiçbir komut dosyayı kapsamıyorsa komut önerilmez; dosyayı analiz etmeyen bir komut bulguyu
  göstermez.

Örnek projede (`samples/demo-firmware`) her bulgu için gösterilen komut çalıştırıldığında, araç bulguyu aynı
dosya:satır ve kuralla yeniden üretir. Doğruluk testi (`pytest --run-slow`) bunu her araç için denetler.
Kanıt bölümü API'de `GET /api/findings/{id}/evidence` ile alınır.

### 8.2 Triage

Bulgu ayrıntı panelinden (veya `esqa triage` ile) durum verilir. *Yanlış pozitif*, *Kabul edilen risk* ve
*Düzeltilmeyecek* durumları **gerekçe zorunludur**; bu bulgular skora ve kalite kapısına girmez ama raporlarda
gerekçesiyle görünür. Her değişiklik kim/ne zaman/eski-yeni durum/yorum olarak denetim izine yazılır. Karar parmak
izine bağlıdır: kod kaydığında veya sonraki analizlerde geçerliliğini korur.

### 8.3 Satır içi bastırma ve sapma

Aynı satırda veya bir önceki satırda (yorum satırı olarak):

```c
strcpy(dst, src);   /* esqa-suppress(esqa:api.strcpy): kaynak 8 bayt sabit, hedef 16 bayt */

/* esqa-deviation(Rule 11.4): Bellek eşlemli çevre birimi erişimi – DEV-012 */
GPIOA->ODR = 1u;
```

* Parantez içinde kural kimliği, `tool:kural`, bulgu türü, `CWE-<n>`, `Rule x.y` / `MISRA x.y` veya `*` yazılabilir
  (virgülle birden fazla). Gerekçe yazılmazsa "gerekçe belirtilmemiş" olarak raporlanır.
* Kısa yazım (`11.4`, `nullPointer`, `787`) kimliğin **sonuna, bir ayraçtan sonra** eşleşir: `11.4` → `Rule 11.4`,
  `nullPointer` → `cppcheck:nullPointer`, `787` → `CWE-787`. `1.4` yalnızca Rule 1.4'tür; Rule 11.4 ve 21.4'ü
  kapsamaz. Aynı kural `esqa.yml` → `suppressions[].rule` için de geçerlidir.
* `esqa-deviation` MISRA uyum matrisinde ihlal yerine **sapma** olarak sayılır.
* Araçların kendi sözdizimleri de tanınır: `NOLINT(...)` / `NOLINTNEXTLINE` (clang-tidy), `// cppcheck-suppress <id>`,
  `nosemgrep`, `gitleaks:allow`.

### 8.4 Yapılandırma ile bastırma

`esqa.yml` → `suppressions`: kural/yol glob'u, isteğe bağlı satır, **gerekçe**, **yazar** ve **son geçerlilik tarihi**.
Tarihi geçen (veya tarihi geçersiz yazılmış) bastırmalar uygulanmaz; analiz günlüğüne `UYARI:` satırı, HTML/PDF
raporun ek bölümüne ve PR/MR özet yorumuna uyarı olarak yazılır – böylece geçici kabuller unutulmaz. Tarih
`2027-06-30` veya `"2027-06-30"` biçiminde yazılabilir.

### 8.4a `#if` ile derleme dışı kalan kod

Metin üzerinde çalışan araçlar (lizard karmaşıklığı, cppcheck ve MISRA eklentisi, semgrep) `#if X … #else … #endif`
bloğunun iki dalını da okur; derleyici yalnız birini derler. esqa, her kaynak dosyanın kendi çeviri biriminde
önişlemcinin atladığı satırları libclang'dan alır ve bu satırlardaki bulguları **bastırır**. Bulgu raporda
"Önişlemci koşuluyla derlemeye girmeyen kod (satır a–b …)" gerekçesiyle görünür, skora girmez. Böylece
`#define ESKI_SURUM (1)` gibi bir anahtarla iki uygulama arasında geçiş yapıldığında sonuç derlenen dala göre değişir.
Başlık dosyaları birden fazla yapılandırmada derlenebildiği için yalnız `.c` dosyalarının kendi dalları
değerlendirilir. Gizli bilgi taraması (gitleaks) etkilenmez: `#if 0` içindeki bir parola da depoda durur.

Karmaşıklık (lizard), kopya kod ve semgrep böyle bir dosyayı **derlenen hâliyle** okur: atlanan satırlar ve dosyanın
koşullu derleme satırları (`#if`, `#elif`, `#else`, `#endif`) satır numaraları korunarak boşaltılır. Aksi hâlde bir
fonksiyonun içindeki anahtar, iki dalın karar noktalarını toplayıp karmaşıklığı şişirir, iki dal birbirinin kopyası
sayılır ve semgrep fonksiyonu ayrıştıramayıp bir kalıbı kaçırabilir.

İç içe derinlik, fonksiyon gövdesindeki iç içe blokların (`if`, `for`, `while`, `switch`, `{ }`) en derin seviyesidir.
Bir koşuldaki `&&`, `||` ve `?:` seviye eklemez: `if ((a != 0U) && (b != 0U) && (c != 0U))` tek seviyedir. lizard'ın
kendi ölçüsü her `&&`'yi bir seviye saydığı için MISRA tarzı açık koşullar yanlışlıkla "derin iç içe" görünüyordu.

### 8.5 Bilinen yanlış pozitif kalıpları

`esqa/rules/false_positives.yaml` araçların gömülü kodda bilinen yanlış pozitiflerini tanımlar (ör. linker sembolleri
arasında işaretçi karşılaştırması, vektör tablosundan çağrılan kesme işleyicilerinin "kullanılmıyor" görünmesi,
CMSIS makro adları). Eşleşen bulgu ya **bastırılır** (gerekçesiyle raporda kalır) ya da **önemi düşürülür**.
Projeye özel kalıplar:

```yaml
analyzers:
  postprocess:
    options:
      false_positives:
        - id: hal-tick-volatile
          rule: "cppcheck:knownCondition*"
          code: "HAL_GetTick\\(\\)"
          reason: "HAL_GetTick() kesmede artan volatile sayaç döndürür"
          action: suppress        # veya downgrade
```

Eşleme alanları: `rule` (glob), `path` (glob), `message`, `code` (kaynak satırı), `function` (düzenli ifade).

Kod içinde uygulanan iki kalıp daha vardır:

* **Linker sembolleri üzerinden sınır dışı erişim.** C ile yazılmış başlangıç kodu `_data_start`, `_sdata`, `_ebss`
  gibi sembolleri tekil değişken olarak bildirip iki sembol arasındaki bölümü kopyalar. gcc `-fanalyzer` bunu
  4 baytlık bir nesnenin dışına yazma olarak, Clang Static Analyzer'ın `ArrayBound` denetleyicisi (LLVM 20'den
  itibaren varsayılan; eski adı `alpha.security.ArrayBoundV2`) "`_sidata` tek elemanlı" erişim olarak raporlar.
  Erişilen nesne projedeki bir linker betiğinde atanmışsa (`_sdata = .;`, `PROVIDE(...)`) ya da bölüm sınırı
  adlarına uyuyorsa bulgu atlanır ve sayısı aracın notunda belirtilir. Başka bir nesnenin taşması raporlanmaya
  devam eder. Aynı nedenle gcc `-fanalyzer`'ın `&_edata - &_sdata` gibi iki linker sembolü arasındaki çıkarma için
  verdiği "farklı nesnelere işaretçi çıkarma" (`-Wanalyzer-undefined-behavior-ptrdiff`) uyarısı da atlanır: fark
  bölüm boyutudur. Sıradan iki dizi arasındaki çıkarma raporlanır.
* **Linker bölümü tabloları.** Firmware, kayıt tablolarını bir linker bölümüne koyup betikte atanan iki sembol
  arasında dolaşır (Crazyflie: `&_log_stop - &_log_start`, `logs[i]`). cppcheck bunu farklı nesneler arasında
  işaretçi çıkarma/karşılaştırma (`subtractPointers`, `comparePointers`) ve tekil değişkenin adresini indeksleme
  (`objectIndex`) olarak raporlar. Tanılamanın işaret ettiği **tüm** nesneler linker sembolüyse (projedeki bir linker
  betiğinde atanmış ya da bölüm sınırı adında) bulgu atlanır ve sayısı aracın notunda belirtilir. `_log_start` gibi
  özel adlar yalnızca linker betiği proje ağacındaysa tanınır.
* **cppcheck'in yanlış hesapladığı `sizeof`.** cppcheck bazı tiplerin boyutunu kendisi hesaplar ve anonim union
  içinde anonim struct bulunan tiplerde fazla bulur (cppcheck 2.22); `memcpy(dst, src8, sizeof(T))` çağrısını,
  `T` 8 bayt olduğu hâlde kritik önemli tampon taşması (`bufferAccessOutOfBounds`) olarak raporlar. esqa böyle bir
  raporda `memcpy`/`memmove`/`memset`/`memcmp` çağrısını clang ile projenin bayraklarıyla ayrıştırır: kopyalanan
  boyut (`sizeof(...)` ya da sabit) ve raporda adı geçen tamponun boyutu (dizi ya da `&nesne`) derleme zamanı
  sabitiyse ve boyut sığıyorsa bulgu atlanır, konumu aracın notunda listelenir. Boyutlardan biri bilinmiyorsa
  (değişken uzunluk, işaretçi) ya da dosya clang ile hatasız ayrıştırılamıyorsa bulgu olduğu gibi kalır.
* **MISRA C:2012 Kural 17.3 ve sistem başlıkları.** cppcheck sistem başlıklarını okumaz; MISRA eklentisi
  bildirimini göremediği ve C standart kütüphanesi listesinde olmayan her çağrıyı "örtük bildirim" (zorunlu kural)
  sayar. Araç zincirinin başlıklarında bildirilen POSIX/BSD fonksiyonları (newlib'de `<string.h>` üzerinden gelen
  `bzero` gibi) böyle raporlanır. esqa bu raporlarda birimi clang ile projenin bayrakları ve araç zincirinin sistem
  başlıklarıyla ayrıştırır: birim hatasız ayrıştırılıyor ve o satırda örtük bildirim tanılaması yoksa bulgu atlanır,
  konumu aracın notunda listelenir. Gerçek örtük bildirimler ve clang'ın hatasız ayrıştıramadığı birimler (ör. eksik
  başlık) raporda kalır. Başlık dosyalarındaki 17.3 raporları bu denetime girmez.
* **MISRA 17.3 ve `asm`.** cppcheck `__asm volatile ( ... )` deyimini (FreeRTOS `portmacro.h`) ve CMSIS'in bu
  anahtar sözcüğe açılan makrolarını (`#define __ASM __asm`, `#define __NOP() __ASM volatile ("nop")`) bildirimsiz
  fonksiyon çağrısı sayar; GCC yerleşiklerini (`__builtin_bswap32`) de tanımaz. Raporun gösterdiği tanımlayıcı
  `asm`/`__asm`/`__asm__`, bu sözcüğe açılan bir proje ya da include dizini makrosu veya `__builtin_` ile başlayan
  bir ad ise bulgu atlanır. Makro için herhangi bir derleyici dalındaki tanım yeterli sayılır (CMSIS GCC, ARMCC ve
  IAR tanımlarını `#if` dallarında tutar). Crazyflie'de 104 bulgu bu kalıptandı.
* **cppcheck `shiftTooManyBitsSigned` ve sağa kaydırma.** cppcheck işaretli bir değerin genişliğinin bir eksiği
  kadar kaydırılmasını sola da sağa da "tanımsız davranış" olarak raporlar (CMSIS `arm_math.h`:
  `(q31_t) x >> 31`). C11 6.5.7'ye göre sola kaydırmada işaret bitine taşma tanımsızdır, sağa kaydırma ise miktar
  genişlikten küçükse tanımlıdır (negatif değerde sonuç derleyiciye bağlıdır). Raporun gösterdiği operatör `>>` ve
  mesajdaki miktar genişlikten küçükse bulgu atlanır, konumu aracın notunda listelenir; sola kaydırma raporları kalır.
* **clang `-Wconditional-uninitialized`.** clang'da varsayılan olarak kapalı olan bu uyarı döngü sayısını hesaba
  katmaz. Sabit sınırlı bir döngüde (`for (i = 0; i < 3; ++i)`) tamamen doldurulan ya da her zaman çalışan bir
  yeniden deneme döngüsünde atanan değişkenler için "başlatılmamış olabilir" der. Bu uyarı **orta** önem ve
  **düşük** güvenle raporlanır. Somut bir yol gösteren `-Wsometimes-uninitialized`, gcc `-Wmaybe-uninitialized` ve
  analizörlerin başlatılmamış değer bulguları yüksek kalır. Aynı yeri bunlardan biri de raporlarsa birleştirilmiş
  bulgu yüksek önemi taşır.
* **Kullanılmayan fonksiyon.** AST'nin göremediği kullanımlar dikkate alınır:
  * kayıt makrosu argümanı (`DECL_COMMAND(fn, …)`, `SYS_INIT(fn, …)`);
  * clang'ın hatayla ayrıştırdığı bir çeviri birimindeki çağrı (eksik `autoconf.h` ifadeyi geçersiz kılar);
  * aynı adın birden fazla tanımı (mimari başına uygulamalar);
  * başlangıç bölümüne konan veya `constructor`, `used`, `externally_visible` özniteliği taşıyan fonksiyonlar.

  Bildirimler, yorumlar ve dizgeler kullanım sayılmaz.
* **Kesme yolunda sabit argümanla kapanan dal.** Çağrı grafiği bağlamdan bağımsızdır: `ledSet(led, …)` hangi LED ile
  çağrılırsa çağrılsın içindeki her çağrı ulaşılabilir sayılır. Crazyflie'nin hata işleyicileri ve `assertFail`
  `ledShowFaultPattern()` üzerinden `ledSet`'i yalnız `LED_GREEN_L/R`, `LED_RED_L/R`, `LED_BLUE_L` sabitleriyle
  çağırır; `ledSetForce` içindeki `syslinkSendPacket` (semafor alan, bloklayan) dalı ise yalnız
  `led == LED_BLUE_NRF` iken çalışır. esqa, kesme işleyicilerinden başlayan ulaşılabilirlikte çağrı noktalarındaki
  sabit argümanları (enum sabiti, tamsayı sabit ifadesi) ve aynen aktarılan parametreleri izler; çağrıyı saran
  `if (param == C)` / `if (param != C)` koşulu (ve `&&` bağlaçları; tek karşılaştırmada `else` dalı) bilinen değerle
  çelişiyorsa o yoldan çağrı alınmaz. Koşul başka biçimdeyse, parametre fonksiyonda değiştiriliyor ya da adresi
  alınıyorsa, değer işlev işaretçisiyle geçiyorsa ya da bir fonksiyona 16'dan fazla farklı değer bağlamıyla
  ulaşılıyorsa değer bilinmez sayılır ve çağrı alınır. Görev bağlamları eskisi gibi hesaplanır.
* **Fonksiyon işaretçisi tablosunun başka üyesi.** `tablo[i].uye()` biçimindeki dolaylı çağrı, tablonun başlatıcısında
  yalnız o üyeye atanan fonksiyonlara çözülür (`.uye = f` ve sıralı `{ f, 0, g }` biçimleri). Crazyflie'de
  `systemTask`, `stateEstimatorInit()` üzerinden `estimatorFunctions[e].deinit()`'i çağırır; bu üye her satırda
  `NOT_IMPLEMENTED` (`NULL`) iken çağrı tablonun `.update` fonksiyonlarına da bağlanıyordu ve sensör füzyonu
  durumu (`qw`, `integralFBx` …) iki görevin paylaştığı değişken gibi görünüyordu. Başlatıcı üyelere eşlenemezse
  (ör. iç içe olmayan karmaşık bir biçim) eskisi gibi tablonun tüm fonksiyonları hedef alınır.

### 8.6 MISRA kural yeniden kategorilendirme planı (GRP)

MISRA Compliance:2020 §5'e göre bir proje, kuralların kategorisini kendi *Guideline Re-categorization Plan*'ı ile
değiştirebilir. esqa bu planı `esqa.yml` içinde okur ve standardın izin verdiği değişikliklere sınırlar:

| Orijinal kategori | İzin verilen yeni kategori |
|---|---|
| Mandatory | yalnızca Mandatory (gevşetilemez) |
| Required | Mandatory veya Required |
| Advisory | Mandatory, Required, Advisory veya **Disapplied** |

```yaml
misra:
  recategorization:
    "15.5": disapplied     # tek çıkış noktası kuralı bu projede uygulanmıyor (Advisory)
    "12.1": disapplied
    "10.4": mandatory      # proje bu kuralı sıkılaştırıyor (Required -> Mandatory)
    "Dir 4.6": required
```

* Kural numaralarını **tırnak içinde** yazın: YAML tırnaksız `20.10`'u `20.1` sayısına çevirir; esqa bu belirsizliği
  hata olarak reddeder. Geçersiz bir plan (bilinmeyen kural, izin verilmeyen değişiklik) yapılandırma hatası verir.
* *Disapplied* kuralların bulguları silinmez; gerekçesiyle **bastırılmış** olarak saklanır (denetim izi), skora ve
  kalite kapısına katılmaz. MISRA matrisinde durumları *Uygulanmıyor (GRP)* olur ve uygunluk oranının payına da
  paydasına da girmez.
* Kategorisi değişen kuralların bulguları yeni kategorinin önemini alır (Mandatory → yüksek, Required → orta,
  Advisory → düşük) ve standart kontrolleri (ör. "Mandatory ihlali yok") etkin kategoriye göre değerlendirilir.
* Yalnızca saf MISRA kural ihlalleri (cppcheck MISRA eklentisi) etkilenir; başka bir aracın bulup bir MISRA kuralına
  eşlediği hata (ör. NULL dereference) planla gizlenmez.
* Plan, uygunluk beyanının bir parçasıdır: raporlarda (HTML/PDF, arayüzdeki MISRA matrisi) listelenir. MISRA'yı hiç
  hedeflemeyen bir projede `analyzers.misra: false` ile eklenti tamamen kapatılabilir. Eklenti kapatıldığında veya seçenekleri değiştiğinde cppcheck önbelleği
  yeniden kullanılmaz (önbellek anahtarı tüm analiz seçeneklerini içerir); önceki yapılandırmanın MISRA bulguları geri gelmez.

### 8.7 MISRA kural kararları (`misra.notes`)

Arayüzdeki **Standart Kuralları** sayfasının MISRA sekmesi 175 MISRA C:2012 kuralının her birini Türkçe açıklama,
gerekçe ve (sık görülen kurallarda) kurala aykırı / uygun örnek kodla gösterir; aynı sayfada CERT C, CWE ve süreç
standartlarının maddeleri de vardır (bkz. `docs/08` §8a). Seçili analizde kuralın durumu, açık ihlalleri ve
projede alınan kararlar da aynı sayfadadır. Bulgu ayrıntısındaki MISRA etiketleri ve Standartlar → MISRA matrisindeki
kural numaraları bu sayfaya bağlantıdır.

Kararlar üç kaynaktan gelir:

| Kaynak | Ne kaydeder | Nerede yazılır |
|---|---|---|
| **Kural kararı** | Kurala projede nasıl uyulduğu ya da hangi koşulda sapıldığı (MISRA Compliance:2020 *deviation permit*) | `esqa.yml` → `misra.notes` |
| **Kategori değişikliği (GRP)** | Kuralın sıkılaştırılması ya da Advisory kuralın kapsam dışı bırakılması | `esqa.yml` → `misra.recategorization` (bkz. [8.6](#86-misra-kural-yeniden-kategorilendirme-planı-grp)) |
| **Bulgu bazında karar** | Tek bir ihlal için sapma, bastırma ya da değerlendirme (kabul edilen risk, yanlış pozitif …) | `esqa-deviation(...)` yorumu, `suppressions`, bulgu ayrıntısındaki değerlendirme |

```yaml
misra:
  notes:
    "11.4":
      note: >-
        Donanım yazmaçlarına CMSIS adres makrolarıyla erişiliyor; tamsayı adresin işaretçiye dönüştürülmesi
        kaçınılmaz. Sapma yalnız CMSIS/HAL yazmaç makrolarını kapsar.
      approved_by: "A. Yılmaz – yazılım kalite sorumlusu"
      date: "2026-12-16"
    "15.5": "Erken dönüş yalnız parametre doğrulamasında kullanılır (kod inceleme kuralı KR-7)."
```

* Değer ya düz metin ya da `note` (zorunlu), `approved_by`, `date` alanlarıdır. Kural numaraları tırnak içinde
  yazılır (`"20.10"`); bilinmeyen kural ya da belirsiz numara yapılandırma hatasıdır.
* Not **bulguları kapatmaz**: yalnızca kararın kendisini belgeler. Kapsamındaki ihlaller için ayrıca
  `esqa-deviation(11.4): …` yorumu, `suppressions` kaydı ya da bulgu değerlendirmesi girilir; bunlar sayfadaki
  "Bulgu bazında kararlar" listesinde gerekçe, kişi ve tarihle görünür.
* Notlar analiz sırasında yapılandırmanın kopyasıyla saklanır; `esqa.yml` değiştikten sonra yeni bir analiz
  çalıştırılmalıdır. Notlar `esqa.yml` ile git'te tutulduğu için kim, ne zaman, neyi değiştirdi izlenebilir.
* Sayfadaki açıklamalar esqa'nın kendi ifadesidir, MISRA'nın resmî metni değildir. Resmî metin lisanslı MISRA C:2012
  belgesinde aynı numarayla bulunur.

---

### 8.8 Yapay zekâ ile düzeltme önerisi (yerel model)

Bulgu ayrıntı panelindeki **Yapay zekâ ile düzelt** bölümü, bulgunun bulunduğu en küçük kod bloğunu (kontrol
satırıyla birlikte: `for (...)`, `if (...)` ve altındaki `{ … }`) bu makinede çalışan bir dil modeline gönderir ve
düzeltilmiş hâlini ister. Karmaşıklık, tek çıkış noktası, `goto`, özyineleme gibi fonksiyonun bütününe ait
kurallarda fonksiyonun tamamı gönderilir (120 satırdan uzunsa bulgunun ±25 satırı). Model bölgenin yalnız bir
parçasını döndürürse (süslü parantezler dengesiz, satırların yarısından azı) bir kez daha sorulur; ikinci yanıt da
eksikse öneri gösterilmez. Kod
makineden çıkmaz: esqa yalnız loopback adresindeki bir [Ollama](https://ollama.com) sunucusuyla konuşur, jeton
ya da hesap gerekmez.

Kurulum:

```bash
brew install ollama          # Linux: https://ollama.com/download
ollama serve &               # macOS uygulaması kuruluysa zaten çalışır
ollama pull qwen2.5-coder:7b # ~4,7 GB; 8 GB RAM'li makinede 3b (~1,9 GB) daha hızlıdır
```

8 GB RAM'li Apple M3'te 7B modelle ölçülen süreler: öneri 15–90 sn (ilk istekte model ~1 dk yüklenir, sonra 30 dk
bellekte kalır), doğrulama 7–15 sn (örnek projeler).

Model ve adres `ESQA_AI_MODEL` / `ESQA_AI_URL` ile değiştirilir; `ESQA_AI=off` özelliği kapatır
([02](02-kurulum.md)). Model yoksa panel nedenini söyler.

Akış üç adımdır ve hiçbir adım kendiliğinden dosyaya yazmaz:

1. **Öneri.** Model hatalı bölgenin yerine geçecek kodu ve bir cümlelik açıklama döndürür. Panel farkı
   (silinen satırlar kırmızı, eklenenler yeşil) gösterir.
2. **Doğrula.** Proje geçici bir dizine kopyalanır, öneri kopyada yerine konur ve analiz kopyada yeniden çalışır.
   Öneri ancak (a) kopya hatasız derlenirse, (b) bulgu ve aynı kuralın o bölgedeki başka bir örneği kalmazsa ve
   (c) dosyada yeni bir bulgu çıkmazsa kabul edilir. Düzenlenen bölgede zaten bulunan bir bulgu (satır metni
   değiştiği için parmak izi değişse de) kuralına göre eşlenir ve yeni sayılmaz. Asıl proje bu adımda değişmez.
3. **Dosyaya yaz.** Yalnız doğrulanmış öneri yazılabilir, ve dosya öneri üretildiğinden beri değişmediyse.
   Ardından **Analizi yeniden çalıştır** ile sonuç kalıcı olarak görünür.

Öneri yalnız en son analizin bulguları için ve dosya o analizden sonra değişmediyse üretilir; aksi hâlde
satır numaraları kaymış olabilir.

Doğrulama reddederse **Sorunları bildirip yeniden dene** reddedilen öneriyi ve analizin onda bulduğu sorunları
("satır 31: MISRA 15.6 …") modele geri verir; **Baştan yeni öneri** geri bildirim olmadan yeniden sorar.

Ölçülen başarı (qwen2.5-coder:7b, 8 GB RAM'li M3, örnek projelerin açıklama yorumları silinmiş kopyası, 11 bulgu,
bulgu başına en fazla 3 tur): 3 öneri doğrulamadan geçti (dizi sınırı `<=`, ilk değeri verilmemiş değişken,
biçim dizesi `"%s"`); 8'i reddedildi (use-after-free, double free, NULL kontrolü, yığın adresi döndürme, `memcpy`
taşması, `strcpy`, `atoi`, paket uzunluğu). Reddedilenlerin hiçbiri dosyaya yazılamazdı: model ya bulguyu
gidermedi ya da yeni bir ihlal (erken `return`, parantezsiz gövde, kullanılmayan parametre, derleme hatası)
ekledi. Geri bildirim turu 7B modelde sonucu değiştirmedi. Daha büyük bir model (ör. `qwen2.5-coder:14b`, 16 GB
RAM) daha çok bulguyu çözer; doğrulama kuralı aynı kalır.

Sınırlar:

* Küçük yerel modeller tek satırlık ve tek fonksiyonluk düzeltmelerde (sınır hatası, parantezsiz `if`, `strcpy`,
  tek çıkış noktası) iyidir; birden fazla dosyaya yayılan mimari sorunlarda (döngüsel `#include`, kesme ile ana
  döngü arasındaki yarış, kopya kod) çoğunlukla doğrulamadan geçemez. Bunlar elle düzeltilir.
* Doğrulama esqa'nın gördüğünü denetler; davranışın aynı kaldığını kanıtlamaz. Dosyaya yazmadan önce farkı okuyun
  ve birim/kart testlerinizi çalıştırın.
* Model adresi yalnız loopback olabildiği için özellik `esqa serve` ile yerel kurulumda çalışır; Docker kapsayıcısı
  ana makinedeki Ollama'ya loopback üzerinden erişemez.
* Öneri analiz sonucunun parçası değildir: analiz ağsız ve deterministik kalır, rapor ve uyumluluk değerlendirmesi
  modelden etkilenmez.

## 9. Kalite skoru

Skor açıklanabilir ve denetlenebilir olacak şekilde basit tutulmuştur (hesap ayrıntısı her analizde "skor açıklaması"
olarak saklanır):

1. Her **aktif**, birinci taraf bulgu bir ceza üretir: `ağırlık(önem) × çarpan(güven)`
   * ağırlık: Kritik 10, Yüksek 5, Orta 2, Düşük 0.5, Bilgi 0
   * güven çarpanı: yüksek 1.0, orta 0.8, düşük 0.4
2. Ceza kod boyutuna bölünür (KLOC, en az 1) ve kategori skoru `100 × e^(−yoğunluk / ölçek)` ile hesaplanır.
   Ölçek: kalite 30, güvenlik 12, mimari 15, bellek 12 (güvenlik en katı).
3. Bellek skoru RAM/Flash kullanımı uyarı eşiğini aşarsa ×0.85, hata eşiğini aşarsa ×0.6 ile çarpılır.
4. Uyumluluk skoru seçili standartların kontrol geçme oranlarının ortalamasıdır. Hiçbir kontrol karara
   bağlanamadıysa (standart seçilmemiş ya da hepsi *değerlendirilmedi*) uyumluluk "–" gösterilir ve %100 sayılmaz.
5. Genel skor ağırlıklı ortalamadır: güvenlik %30, kalite %25, bellek %15, mimari %15, uyumluluk %15. Uyumluluk
   yoksa ağırlıkları oranlanarak dağıtılır (güvenlik %35, kalite %29, bellek/mimari %18).
6. **Açık kritik güvenlik bulgusu varsa genel skor en fazla 59'dur** – bu durumdaki bir ürün diğer alanlar ne kadar
   temiz olursa olsun "iyi" görünmemelidir.

Notlar: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, E ≥ 40, F < 40.

**Arayüzde hesap tablosu.** Genel Bakış'taki *Kalite skoru* kartının sağ üstündeki ünlem simgesinin üzerine gelince
(ya da klavyeyle odaklanınca) bu analizin hesabı tablo olarak açılır: kod boyutu (KLOC), her bileşenin cezalı bulgu
sayıları önem düzeyine göre, ceza, yoğunluk, tolerans (ölçek), alt skor, ağırlık ve katkı; katkıların toplamı olan
ağırlıklı ortalama, kritik güvenlik sınırı ve sonuçtaki not. Sayılar analiz sonucundaki `score.detail` alanından
gelir (JSON raporunda da bulunur). Bu alan eklenmeden önce kaydedilmiş analizlerde tablo yerine metin açıklama
satırları gösterilir; analiz yeniden çalıştırılınca tablo gelir.

Aynı simge *Kod Kalitesi*, *Güvenlik* ve *Mimari* sayfalarındaki alt skor kartlarında da vardır. Orada yalnız o
bileşenin hesabı adım adım gösterilir: kod boyutu, önem düzeyine göre cezalı bulgu sayıları ve ağırlıkları, güven
çarpanıyla toplam ceza, yoğunluk, `100 × e^(−yoğunluk / tolerans)` formülüne yerleştirilmiş sayılar ve alt skorun
genel skora katkısı (ağırlık × alt skor).

---

## 10. Kalite kapısı

| Ayar | Varsayılan | Anlam |
|---|---|---|
| `enabled` | `true` | |
| `only_new` | `true` | Baseline varsa yalnızca **yeni** bulgular değerlendirilir (eski teknik borç birleştirmeyi engellemez). Baseline yoksa tüm bulgular. |
| `max_new` | `{critical: 0, high: 0}` | Önem başına izin verilen yeni bulgu sayısı |
| `max_total` | `{}` | Önem başına toplam sınır (baseline'dan bağımsız) |
| `min_score` | – | En düşük genel skor |
| `max_ram_pct`, `max_flash_pct` | – | Bellek kullanım sınırı (%) |
| `block_on_secrets` | `true` | Gizli bilgi / sabit kimlik bilgisi bulgusu varsa başarısız |
| `block_on_cycles` | `false` | Döngüsel modül bağımlılığı varsa başarısız |

Kapı sonucu her koşul için gerçek değer ve sınırla birlikte raporlanır; engelleyen bulguların listesi JUnit, Markdown
(MR yorumu) ve arayüzde gösterilir.

**Karşılaştırılamayan bulgular.** Bir analizör yalnız bu analizde ya da yalnız baseline'da çalışmış olabilir. Örnek
durumlar: SARIF yalnız MR hattında verilmiştir, baseline'da derleme başarısız olmuştur ya da analizör yeni
etkinleştirilmiştir. Böyle bir analizörün bulguları için baseline durumu belirlenemez:

* Yalnız o analizörün raporladığı bulgular **karşılaştırılmadı** olarak işaretlenir. Bunlar `max_new` koşullarına
  girmez. Aksi hâlde aracın bütün eski bulguları "yeni" sayılır ve her birleştirmeyi engellerdi.
* Baseline'da yalnız böyle bir analizörün raporladığı bulgular **düzeltildi** sayılmaz.

Aynı bulguyu her iki tarafta çalışan başka bir analizör de raporlamışsa (birleşmiş bulgu), karşılaştırma normal
yapılır. Analiz günlüğü kaç bulgunun karşılaştırılmadığını yazar. Arayüzün bulgu filtresinde de "Karşılaştırılmadı"
seçeneği vardır. Bu bulgulara sınır koymak için `max_total` kullanın.

---

## 11. Raporlar

| Biçim | Kullanım |
|---|---|
| **PDF / HTML** | Yönetim ve denetim raporu: özet, skor açıklaması, standart durumu ve uyarı notu, MISRA matrisi, bellek, mimari, güvenlik, SBOM, ayrıntılı bulgular (kod parçası ve öneriyle) |
| **JSON** | Tam analiz sonucu (sunucuya yükleme, arşiv, baseline olarak kullanma) |
| **SARIF 2.1.0** | GitHub code scanning, GitLab, Azure DevOps, IDE eklentileri, SonarQube içe aktarma |
| **GitLab Code Quality** | MR diff görünümünde bulgular |
| **JUnit XML** | CI test sekmesi (kapı koşulları ve bulgular test sonucu olarak) |
| **CycloneDX 1.5** | SBOM + zafiyetler (VEX analiz durumuyla: *exploitable / not_affected*) |
| **CSV** | Tablo işlemcide analiz |
| **Markdown** | MR/PR yorumu, CI özet sayfası |

SARIF ve CycloneDX çıktıları test paketinde resmî JSON şemalarına göre doğrulanır.

---

## 12. Standart uyumluluğu ve manuel inceleme

Her standart, `esqa/standards/catalog.yaml` içinde **kontrollerden** oluşur:

| Kontrol türü | Değerlendirme |
|---|---|
| `findings` | Seçiciye uyan aktif bulgu sayısı ≤ sınır → *geçti*; aksi halde *başarısız* (veya *uyarı*). Gerekli analizör çalışmadıysa **değerlendirilmedi**. |
| `metric` | Ölçülen metrik hedefle karşılaştırılır (ör. en yüksek CCN ≤ `ccn_error`). Metrik yoksa *değerlendirilmedi*. |
| `analyzer` | Gerekli analizörlerden en az biri çalıştı mı (süreç kanıtı). |
| `manual` | İnsan incelemesi gerekir; kayıt yoksa **manuel**. |

Manuel kontroller Standartlar sayfasında **İnceleme kaydet** ile kapatılır: sonuç (*geçti / başarısız / uygulanamaz*),
inceleyen, yorum, kanıt bağlantısı (ör. doküman yönetim sistemindeki GEP). Kayıtlar projeye bağlıdır ve sonraki tüm
analizlerde geçerlidir.

Standart durumu: başarısız kontrol varsa **uyumsuz**; uyarı, manuel veya değerlendirilmemiş kontrol varsa **kısmi**;
hepsi geçtiyse **uyumlu**; hiçbir kontrol değerlendirilemediyse **değerlendirilmedi**.

> Bu durumlar bir *değerlendirme kanıtıdır*, sertifikasyon veya uygunluk beyanı değildir (bkz.
> [standart araştırması](01-standartlar-arastirmasi.md)).

---

## 13. Sınırlamalar

* Statik analiz tüm hataları bulamaz; "bulgu yok" hata olmadığını kanıtlamaz. Doğruluk ölçümü için bkz.
  [doğruluk raporu](accuracy-report.md). Örnek projede bu sınır bilerek gösterilir: `App/Src/telemetry.c`'deki dört
  hata (ters bölücü oranı, görevler arası kilit sırası tersliği, 1 ms periyotlu görevde ~3 ms meşgul bekleme, 16 bitlik
  sıra numarası taşması) dil kuralları açısından doğru koddur ve hiçbir araç tarafından raporlanmaz. Bu sınıflar
  gereksinim tabanlı birim testi, zamanlama ölçümü/WCET analizi, kilit sırası denetimi ve protokol testleriyle
  doğrulanmalıdır (raporun "Statik analizin kapsamı dışındaki hatalar" bölümü).
* Derlenmeyen veya include/define bilgisi eksik projelerde araçlar daha az bulgu üretir ve daha çok yanlış pozitif verir;
  `compile_commands.json` sağlanması önerilir. Derleme sırasında üretilen başlıklar (Kconfig `autoconf.h` vb.) için
  `sources.generated_headers` kullanılabilir.
* Stack ve veri akışı analizleri yol-duyarsızdır: yalnız belirli bir parametre değerinde (ör. tek bir LED kimliği)
  çalışan bir dal, o değerle hiç çağrılmayan görevlerin en kötü yoluna da eklenir. Bu tür sonuçlar gerekçeyle bastırılmalı
  ve hedefte `uxTaskGetStackHighWaterMark` ile doğrulanmalıdır.
* İşlev işaretçileri ve dolaylı çağrılar çağrı grafiğinde çözümlenemeyebilir; bu durumda en kötü stack yolu
  *bilinmiyor* olarak işaretlenir ve `stack.options.external_stack` ile elle tanımlanabilir.
* Eşzamanlılık analizi sezgiseldir (FreeRTOS API'leri ve kesme işleyici adlandırma kuralları); kilitleme sırasını veya
  bellek modelini tam doğrulamaz. Bir erişimin kilit altında olup olmadığı fonksiyon içinde kaynak sırasıyla
  belirlenir: `xSemaphoreTake`/`xSemaphoreTakeFromISR` (tampon argümanı `NULL` olan `xQueueReceiveFromISR`),
  kritik bölge ve kesme kapatma girişleri bölgeyi açar; `xSemaphoreGive`/`xSemaphoreGiveFromISR` (kilit alan bir
  fonksiyonda `xQueueGenericSend`/`xQueueGiveFromISR`) kapatır. `return` ile biten bir bloktaki bırakma
  (`if (!ok) { give(m); return; }`) yalnız o bloğu etkiler. Her çağrısı kilit altında yapılan ve adresi alınmayan
  bir fonksiyonun erişimleri de korumalı sayılır (çağırana yayılım). Koşula bağlı alma/bırakma yollarını ayrı ayrı
  izlemez: koşullu bir dalda bırakılan kilit, o bloktan sonrası için bırakılmış kabul edilir.
* Bağımlılık zafiyet veritabanı esqa ile birlikte gelen seçilmiş bir listedir; güncel tarama için `online: true`
  (OSV.dev) veya kurum veritabanı (`extra_db`) kullanılmalıdır.
* CPU zamanlaması statik olarak kesin hesaplanmaz (bkz. bölüm 5).
