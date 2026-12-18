# Teknik Mimari

Bu belge esqa'nın (Embedded Software Quality & Security Analyzer) iç yapısını, veri akışını, tasarım kararlarını ve
genişletme noktalarını anlatır. Hedef okuyucu aracı geliştirecek, işletecek veya denetimde savunacak mühendislerdir.
Kurulum için [02-kurulum.md](02-kurulum.md), kullanım için [03-kullanim-kilavuzu.md](03-kullanim-kilavuzu.md).

---

## 1. Tasarım ilkeleri

| İlke | Uygulama |
|---|---|
| **Tek bulgu modeli** | Her araç çıktısı aynı `Finding` yapısına dönüştürülür (kural, kategori, tür, önem, güven, CWE, standart eşlemesi, öneri). Raporlar, skor, kalite kapısı ve uyumluluk bu modelden beslenir; araç eklemek bunları değiştirmez. |
| **Sınıflandırma tek yerde** | Araçların kendi kural kimlikleri `knowledge.py` bilgi tabanında tür/CWE/önem/standart/öneriye eşlenir. Aynı hata hangi araçtan gelirse gelsin aynı sınıfı alır – çapraz araç birleştirme ve uyumluluk değerlendirmesinin ön koşulu. |
| **Açıklanabilir skor** | Skor formülü sabit, belgeli ve her çalıştırmada adım adım `score.explanation` (metin) ve `score.detail` (arayüzdeki hesap tablosunun sayıları) olarak kaydedilir (bkz. §7). |
| **Eksik araç ≠ başarı** | Kurulu olmayan/çöken bir analizör analizi durdurmaz, ama ona dayanan standart kontrolleri *değerlendirilmedi* olur ve skor bu kontrolleri geçmiş saymaz. |
| **Çevrimdışı çalışma** | Zafiyet veritabanı, MISRA/CERT katalogları, semgrep kuralları pakette gelir. İnternet yalnızca isteğe bağlı OSV.dev sorgusu için kullanılır (savunma/raylı sistem ortamları genellikle hava boşluklu). |
| **Denetim izi** | Triage kararları (kim, ne zaman, eski/yeni durum, gerekçe) silinmez; bastırmaların gerekçesi, yazarı ve son tarihi vardır; her rapor araç sürümlerini ve yapılandırma özetini içerir. |
| **Kararlı kimlik** | Bulgu parmak izi satır numarasından bağımsızdır; ilgisiz düzenlemeler "yeni bulgu" üretmez (§5.3). |
| **Depo içeriği güvenilmez girdidir** | `esqa.yml` analiz edilen depoda durur. Kod çalıştırabilecek her şey (build komutu, araç argümanları, git referansları) politika veya izin listesinden geçer (§10). |

---

## 2. Bileşenler

```mermaid
flowchart LR
  subgraph İstemciler
    UI[Web arayüzü<br/>React SPA]
    CLI[esqa CLI]
    CI[CI/CD hattı<br/>esqa ci]
    WH[GitHub / GitLab<br/>webhook]
  end
  subgraph Sunucu["esqa sunucusu (FastAPI)"]
    API[REST API + SSE]
    JM[JobManager<br/>iş kuyruğu]
  end
  subgraph Motor["Analiz motoru (Python paketi)"]
    SVC[service.analyze]
    PL[Pipeline]
    AN[Analizörler]
    PP[Son işleme]
    CMP[Uyumluluk]
    SC[Skor + Kapı]
    REP[Raporlama]
  end
  DB[(SQLite / PostgreSQL)]
  WS[(Çalışma alanı<br/>git klonları)]
  TOOLS[[cppcheck · clang-tidy · gcc · semgrep<br/>gitleaks · libclang · binutils]]

  UI --> API
  WH --> API
  CI -- "--upload" --> API
  CLI --> SVC
  CI --> SVC
  API --> JM --> SVC
  SVC --> PL --> AN --> TOOLS
  PL --> PP --> CMP --> SC
  SVC --> DB
  API --> DB
  JM --> WS
  API --> REP
  CLI --> REP
```

* **Motor bağımsızdır:** CLI ve sunucu aynı `service.analyze()` fonksiyonunu çağırır. CI hattında sunucu gerekmez;
  sonuç istenirse `--upload` ile merkezi sunucuya aktarılır.
* **Sunucu durumsuz değildir ama yataydan bağımsızdır:** iş kuyruğu süreç içidir; birden fazla sunucu örneği aynı
  veritabanını paylaşabilir, ancak aynı projeyi aynı anda iki örnekte analiz etmek desteklenmez (proje kilidi
  süreç içidir).

### 2.1 Dizin yapısı

```
backend/esqa/
├── cli.py              komut satırı (analyze, ci, report, gate, compare, serve, triage ...)
├── service.py          analiz isteği → proje yükleme, baseline çözümü, pipeline, kayıt
├── pipeline.py         analizör planlama ve paralel yürütme, özet
├── config.py           esqa.yml şeması (pydantic) ve yükleme
├── models.py           Finding, RunResult, ToolStatus, ScoreBreakdown, RunSummary
├── knowledge.py        araç kuralı → tür/CWE/önem/standart/öneri bilgi tabanı
├── scoring.py, gate.py skor ve kalite kapısı
├── ci.py               CI sağlayıcı algılama, MR/PR yorumu, job summary
├── evaluation.py       expected_findings.yaml'a göre doğruluk ölçümü
├── analyzers/          16 analizör (base.py: arayüz + kayıt)
├── core/
│   ├── project.py      kaynak keşfi, üçüncü taraf ayrımı, compile_commands, araç zinciri
│   ├── codemodel.py    libclang tabanlı anlamsal kod modeli (çağrı grafiği, globaller, include'lar)
│   ├── postprocess.py  tekilleştirme, birleştirme, parmak izi, bastırma, triage, baseline farkı
│   ├── evidence.py     bulgu kanıtı: üreten araç komutu (yeniden çalıştırılabilir), yöntem, güven gerekçesi
│   ├── mapfile.py      GNU ld map / ELF ayrıştırma
│   ├── rtos.py         FreeRTOS/CMSIS-RTOS görev keşfi (kod modeli + sarmalayıcı makro genişletme)
│   ├── cmacro.py       C makro değerlendirici (sabit ifadeler) ve fonksiyon benzeri makro genişletici (#, ##)
│   ├── argpolicy.py    esqa.yml'den gelen araç argümanları için izin listeleri
│   └── git.py, graph.py, utils.py
├── standards/          catalog.yaml (10 standart), compliance.py, misra.py (MISRA/CERT katalogları)
├── reporting/          exporters.py (SARIF, CycloneDX, GitLab, JUnit, CSV, MD, JSON), html.py + şablon (HTML/PDF)
├── storage/db.py       SQLAlchemy modeli, şema yükseltme, sorgular
├── api/                app.py (REST + SSE + webhook + statik UI), jobs.py (iş kuyruğu, git checkout)
├── rules/semgrep/      gömülü C güvenlik kuralları
├── data/vulndb.json    çevrimdışı zafiyet veritabanı
└── web/                derlenmiş arayüz (frontend/ → npm run build)
frontend/src/           React 19 + TypeScript + TanStack Query + Tailwind 4 + Recharts + Cytoscape
```

---

## 3. Analiz hattı

```mermaid
sequenceDiagram
  participant S as service.analyze
  participant P as Project
  participant B as Baseline
  participant PL as Pipeline
  participant A as Analizörler
  participant PP as postprocess
  S->>P: esqa.yml + kaynak keşfi + compile_commands + araç zinciri
  S->>B: baseline çözümü (auto / none / run / dosya / branch: / git:)
  S->>PL: RunOptions (only/skip, run_build, baseline, triage, manuel incelemeler)
  PL->>PL: plan_analyzers (topolojik sıra, atlama nedenleri)
  par bağımsız analizörler paralel
    PL->>A: run() → AnalyzerOutput(findings, metrics, notes)
  end
  PL->>PP: tekilleştir → 3. taraf → kod parçası → YP kuralları → birleştir → parmak izi → bastırma → triage → baseline farkı
  PL->>PL: uyumluluk → skor → özet
  S->>S: kalite kapısı, veritabanına kayıt
```

### 3.1 Proje modeli (`core/project.py`)

* **Kaynak keşfi:** `sources.include` / `exclude` glob'ları; varsayılan dışlamalar (`build/`, `.git/`, `.esqa/` ...).
* **Üçüncü taraf ayrımı:** `third_party` glob'ları (varsayılan: `Middlewares`, `Drivers/CMSIS`, `*_HAL_Driver`,
  `FreeRTOS/Source`, `lwip`, `mbedtls` ...). Bu dosyalardaki bulgular toplanır ama skora/kapıya girmez; proje
  düzeyi bulgular (bellek bütçesi, SBOM zafiyeti) bu işaretlemeden muaftır.
* **Derleme bayrakları:** `compile_commands.json` (CMake/Bear/STM32CubeIDE) varsa dosya başına `-I`, `-D`, `-std`,
  hedef CPU bayrakları alınır; yoksa `esqa.yml`'deki `include_dirs`/`defines`/`cflags` ile sentezlenir.
* **FreeRTOS port ve heap seçimi:** çekirdek ağacı `portable/` altında onlarca port ve beş `heap_N.c` taşır; hepsi
  analiz edilirse aynı `xPortStartScheduler`/`pvPortMalloc` tanımları çakışır ve yanlış heap şeması raporlanır.
  Kullanılan port ve heap şu kanıt sırasıyla belirlenir: `compile_commands.json`'daki derlenen dosyalar,
  include yolundaki `portable/<derleyici>/<port>`, çekirdek dışındaki derleme dosyaları (Makefile, Kbuild, CMake,
  `.mk`, IDE projeleri; yorumlar ayıklanır) ve ağaçta tek bir `heap_N.c` bulunması. Seçilmeyen port/heap dosyaları
  analizden çıkarılır (`Common/` yalnızca MPU portlarında tutulur); kanıt yoksa hiçbir dosya çıkarılmaz. Seçim
  ve kaynağı `freertos` notlarında, SBOM'da (`freertos:port`, `freertos:heap`) ve CVE port koşullarında kullanılır.
* **Araç zinciri:** proje ARM görünüyorsa (`-mcpu`, `startup_*.s`, `.ld`, CMSIS) `arm-none-eabi-gcc`, değilse host
  GCC. Sistem include dizinleri derleyiciden sorgulanır; clang tabanlı araçlara `--target=arm-none-eabi` verilir.

### 3.2 Planlama ve yürütme (`pipeline.py`)

Her analizör `analyzers/base.py`'deki `Analyzer` sınıfından türer ve `@register` ile kaydolur:

| Öznitelik | Anlam |
|---|---|
| `name` | `esqa.yml` → `analyzers:` anahtarı |
| `category` | varsayılan bulgu kategorisi (quality, security, memory, architecture) |
| `requires` | sonucunu **zorunlu** tükettiği analizörler: onlar başarısız olursa bu da çalışmaz |
| `after` | etkinse önce çalışması gerekenler (yalnız sıralama) |
| `executable` | gereken harici program; yoksa analizör "araç yok" olarak atlanır |
| `metrics_key` | `run.metrics` içindeki bölüm adı |

`plan_analyzers` etkin analizörleri seçer (`only` verildiyse gereksinimleriyle birlikte), atlananların nedenini
kaydeder ve topolojik sıralar. `_execute`, bağımlılıkları tamamlanmış analizörleri bir `ThreadPoolExecutor`
üzerinde paralel başlatır; bir analizörün istisnası yalnızca onu başarısız sayar (`ToolStatus.error`), diğerleri
devam eder. İptal (`cancel_event`) her adımda kontrol edilir.

Bağımlılık grafiği (oklar "önce çalışır"):

```mermaid
flowchart LR
  build --> cppcheck & clang_tidy & gcc & memory & stack & architecture
  architecture --> insecure_api & concurrency & stack & freertos
  stack --> freertos
  concurrency --> freertos
  sbom ==>|requires| dependency_vulns
  complexity
  duplication
  semgrep
  gitleaks
```

### 3.3 Analizörler

| Analizör | Girdi | Yöntem | Ana metrikler |
|---|---|---|---|
| `build` | `build.command` | Projeyi derler; ELF, map, `.su`, `.ci` üretir (sunucuda `ESQA_BUILD_POLICY`) | dönüş kodu, uyarı/hata sayısı |
| `cppcheck` (+`misra`) | kaynak, `compile_commands` | cppcheck XML; MISRA eklentisi; kural → bilgi tabanı. `--cppcheck-build-dir` önbelleği proje kökü, tüm argümanlar, eklenti yapılandırması ve kural metinlerinden türetilen anahtarla ayrılır; seçenek değişince (örn. MISRA kapatılınca) eski sonuçlar yeniden kullanılmaz. Include yolu analiz edilen yapılandırmaya göre daraltılır, paralellik belleğe göre sınırlanır (aşağıda) | MISRA kural başına ihlal, include dizini sayısı, en büyük birim yükü |
| `clang_tidy` | kaynak + bayraklar | CERT, bugprone, clang-analyzer (yol duyarlı) | – |
| `gcc` (+`gcc_analyzer`) | kaynak + bayraklar | `-fdiagnostics-format=json` (GCC 16+ bu biçimi kaldırdı: `sarif-stderr` okunup aynı yapıya çevrilir), katı uyarı seti, `-fanalyzer`; tanılama üretmeden başarısız olan derleyici araç hatası sayılır | seviye bazında uyarı sayısı, kullanılan tanılama biçimi |
| `semgrep` | kaynak | esqa kural seti (11 kural: protokol uzunluk alanı taint, format dizgisi, zayıf kripto ...); ayrıştırılamayan ve kısmen ayrıştırılan dosyalar dosya bazında notlara yazılır (bu dosyalarda kurallar çalışmamıştır) | ayrıştırma kapsamı |
| `gitleaks` | kaynak (+git geçmişi) | gizli bilgi tespiti; değer raporda maskelenir | – |
| `complexity` | kaynak (derlenen hâl) | lizard: CCN, NLOC, parametre; iç içe blok derinliği (esqa) | fonksiyon listesi, satır sayıları (KLOC) |
| `duplication` | kaynak | token tabanlı klon tespiti (tanımlayıcı normalizasyonu; veri tablolarında literaller ham değeriyle karşılaştırılır, yalnızca veri içeren klonlar ayrı sınıflanır) | kod satırı bazında tekrar oranı, klonlar, veri tablosu tekrarları |
| `architecture` | kod modeli | modül bağımlılığı, Tarjan SCC ile döngüler, Martin metrikleri (Ca/Ce/I), global erişim, kullanılmayan fonksiyon/include, özyineleme | modül grafiği, globaller |
| `insecure_api` | kod modeli | gerçek çağrı noktalarında yasaklı API (makro/yorum içi eşleşme yok) | – |
| `concurrency` | kod modeli | yürütme bağlamları (ISR, görevler, timer) × paylaşılan değişken erişimi, kritik bölge/mutex, `volatile`, ISR'de ISR-güvenli olmayan RTOS API | paylaşılan değişkenler |
| `memory` | ELF + map + linker betiği | bölge/bölüm/modül/sembol bazında RAM/Flash; heap/stack ayrımı | RAM/Flash kullanım yüzdesi |
| `stack` | `.su` + `.ci` (+ yoksa kendi derlemesi) + kod modeli | çağrı grafiğinde en kötü yol toplamı; özyineleme/VLA/dolaylı çağrı → "sınırsız". Kendi derlemesinde önceki çalıştırmanın `.o/.su/.ci` dosyaları önce silinir ve yalnızca başarılı derlemelerin çıktıları okunur (GCC başarısız derlemede de boş `.su` bırakır). Kesme işleyicileri ada göre tekilleştirilir; alternatif tanımlar listelenir | fonksiyon başına en kötü durum, ISR üst sınırı |
| `freertos` | `FreeRTOSConfig.h`, görev oluşturma çağrıları, stack sonuçları, isteğe bağlı çalışma zamanı dökümü | görev stack ihtiyacı (+bağlam yükü) ↔ ayrılan; yapılandırma denetimi; heap bütçesi; ölçülen CPU yükü ve high-water mark | görev tablosu, CPU yükü |
| `sbom` | sürüm başlıkları | FreeRTOS, CMSIS, HAL, lwIP, mbedTLS, FatFs, cJSON, TinyUSB + araç zinciri → CycloneDX 1.5 | bileşen listesi |
| `dependency_vulns` | SBOM | çevrimdışı veritabanı (+`extra_db`, +OSV.dev); sürüm aralığı ve **port/yapılandırma koşulu** (örn. FreeRTOS MPU portları) | eşleşen CVE'ler |
| `sarif_import` | dış araçların SARIF 2.1.0 dosyaları (`options.files`, `--sarif`) | CodeQL kural meta verisi sürücü ve `tool.extensions` içinden; önem `security-severity` → `level` → `problem.severity`; CWE/CERT/MISRA etiketlerden; CWE → bulgu türü (araçlar arası birleştirme için); yollar `uriBaseId` zinciri ve en uzun son ek eşlemesiyle; araç içi bastırmalar alınmaz. GCC (`GNU C…` sürücüsü) ve cppcheck SARIF'i yerel araç adı, kural kimliği ve bilgi tabanıyla eşlenir. Dosya verilmezse planlamada atlanır (`Analyzer.not_applicable`) | dosya/araç başına alınan, bastırılmış, proje dışı sonuç sayısı |

**Include erişilebilirliği ve bellek (`core/includes.py`).** cppcheck'in önişlemcisi (simplecpp), `-D` ile tek bir
yapılandırmayı denetlese de her `#if` dalında adı geçen başlığı yükler. Çok hedefli projelerde bir dağıtıcı başlık
(`#if CONFIG_MACH_STM32F0 … #elif CONFIG_MACH_STM32H7 …`) her çeviri birimine dokuz aygıt ailesinin yazmaç
başlıklarını taşır. Klipper'da bu, birim başına 160 MB metin ve işçi başına yaklaşık 2,4 GB bellek demekti; analiz
çekirdek tarafından sonlandırılıyordu. Bu yüzden cppcheck'ten önce üç adım uygulanır:

1. **Koşul değerlendirme.** Koşullar analiz edilen yapılandırmayla değerlendirilir: yapılandırmadaki `-D`'ler ve yol
   boyunca görülen `#define`/`#undef`'ler; tanımsız makro 0'dır. Değerlendirme kendi yazdığımız küçük bir C ifade
   ayrıştırıcısıyla yapılır, `eval` kullanılmaz. Taşma, sıfıra bölme ve `**` gibi geçersiz girdiler "bilinmiyor"
   sayılır. Bilinmeyen bir koşulun dalı etkin kabul edilir; çözülemeyen hesaplanmış bir `#include` budamayı tamamen
   kapatır.
2. **Dizin budama.** Hiçbir etkin `#include`'un çözümlenmediği include dizinleri yola eklenmez.
3. **Dosya budama (bağlantı katmanı).** Kullanılan bir dizinde yalnız etkin olmayan dallarda geçen başlıklar varsa
   (örneğin bir aygıt paketinin ~25 parça başlığı), dizin yerine etkin dosyaların sembolik bağlantılarından oluşan
   bir ayna verilir. Ayna mutlak yol yapısını korur, böylece etkin başlıklar arasındaki göreli include'lar çözülmeye
   devam eder. Bulgu konumları ayna önekinden arındırılıp özgün yola çevrilir.

Analiz edilen kod değişmez. Klipper STM32F407'de cppcheck bulguları budamalı ve budamasız birebir aynıdır
(2236 = 2236) ve süre 22 saniyeden 8 saniyeye iner; Crazyflie'de bulgular yine aynıdır (3536 = 3536). `-D`
verilmeyen projelerde cppcheck tek yapılandırmayla çalışır (`--max-configs=1`); budamanın varsaydığı da budur.

**Derleyici makroları.** cppcheck hiçbir derleyici makrosunu önceden tanımlamaz. CMSIS `__GNUC__` göremeyince
`#error Unknown compiler` ile durur (`cmsis_compiler.h`, `arm_math.h`) ve cppcheck o çeviri birimini sessizce
bırakır: Crazyflie'nin 550 biriminden 441'i hiç denetlenmiyordu. esqa araç zincirinin hedef makrolarını
(`cc <hedef bayrakları> -dM -E -x c /dev/null`; `__STDC*`, `__FILE__` gibi cppcheck'in kendi tanımladıkları hariç)
çalışma dizinine bir başlık olarak yazar ve `--include` ile verir. esqa'nın bu başlıktaki MISRA raporları (Kural 21.1)
atılır. Yine de `#error`'da duran birimler varsa yönerge konumlarıyla bir notta bildirilir. Bulgunun kanıt komutu
başlığı aynı derleyici komutuyla yeniden üretir. `cppcheck.options.compiler_macros: false` eski davranışa döner.
Crazyflie'de cppcheck süresi 18 sn'den yaklaşık 70 sn'ye çıkar, toplam analiz 66 sn'den 80-110 sn'ye.

Paralel iş sayısı ölçülen bellekle sınırlanır. Kullanılabilir bellek `MemAvailable` ve cgroup sınırından okunur.
İşçi başına bellek, en büyük birimin yüklediği metnin cppcheck için yaklaşık 16, MISRA eklentisiyle yaklaşık 26 katı
artı sabit pay olarak tahmin edilir. İş sayısı düşürülürse bu bir notla bildirilir.

**Kod modeli (`core/codemodel.py`).** libclang ile her çeviri birimi bir kez ayrıştırılır; fonksiyon tanımları,
doğrudan/dolaylı çağrılar, global ve fonksiyon-statik değişkenlere her okuma/yazma erişimi (kritik bölge içinde mi),
include grafiği ve başlıklardan gerçekten kullanılan bildirimler çıkarılır. Model çalıştırma başına önbelleğe alınır
ve `architecture`, `insecure_api`, `concurrency`, `stack`, `freertos` tarafından paylaşılır. libclang yoksa bu
analizörler sınırlı (metin tabanlı) moda düşer ve bunu notlarında belirtir. Ayrıştırma `-j` iş parçacığıyla paralel, AST
dolaşımı tek iş parçacığında ve dosya sırasıyla yapılır (sonuç belirlenimcidir). Ayrıştırılmış ama henüz dolaşılmamış
birim sayısı `2 × -j` ile sınırlıdır: sınırsız kuyrukta birimler libclang'ın yerel belleğinde birikiyordu (Crazyflie,
551 birim: 1,7 GB; sınırla 263 MB, süre aynı). Aynı adlı birden fazla harici tanım varsa (kart veya platform başına
uygulamalar) model, derleme veritabanının derlediği tanımı tutar ve çağrıları ona bağlar; `stack` analizörünün
çağrı grafiği de aynı kuralı uygular. Veritabanı yoksa ayrıştırma sırasındaki ilk tanım kullanılır.

### 3.4 Son işleme (`core/postprocess.py`)

Sıra önemlidir; her adım bir sonrakinin girdisini kararlı hale getirir:

1. **Tam tekrarları ayıkla** – aynı araç/kural/konum/mesaj.
2. **Üçüncü taraf işaretle** – proje düzeyi türler hariç.
3. **Kod parçası ekle** – bulgu satırı ±2 satır.
4. **Yanlış pozitif kuralları** – yerleşik + `postprocess.options.false_positives`: kural/dosya/kod deseni eşleşirse
   bastır veya önemi düşür (örn. CMSIS `__IO` makroları, HAL `UNUSED()`).
5. **Araçlar arası birleştirme** – aynı dosya:satırdaki, *uyumlu türde* bulgular (örn. cppcheck `arrayIndexOutOfBounds`
   + clang-tidy + gcc `-Warray-bounds`) tek bulguda toplanır; en yüksek öncelikli kaynak birincil olur, diğerleri
   `also_reported_by` listesine girer, güven derecesi yükselir. Her kaynaktan (araç + analizör) en çok bir bulgu
   katılır. Bu yüzden bir aracın aynı satırdaki iki ayrı tanılaması ayrı kalır, ama aynı aracın aynı kuralı başka
   bir analizörden (yerel `gcc` ile içe aktarılan GCC SARIF'i) gelirse tek bulgu olur.
6. **Parmak izi** (§5.3).
6a. **MISRA GRP** – `misra.recategorization`: Disapplied kuralların MISRA bulguları gerekçesiyle bastırılır,
   yeniden kategorilenenler yeni kategorinin önemini alır (MISRA Compliance:2020 §5).
7. **Satır içi bastırma** – `// esqa-suppress[kural]: gerekçe`, `esqa-deviation`, `NOLINT`, `cppcheck-suppress`.
8. **Yapılandırma bastırması** – `suppressions:` (kural/yol glob'u, satır, gerekçe, yazar, son tarih). Süresi dolan
   kural uygulanmaz ve rapora uyarı olarak yazılır.
9. **Triage** – veritabanındaki kararlar parmak iziyle uygulanır.
10. **Baseline farkı** – her bulgu `new` / `existing`; baseline'da olup artık olmayanlar `fixed_findings`.

Son işlemden önce `core/evidence.attach_repro`, analiz boyunca `run_cmd` ile çalıştırılan komutları (proje köküne
göre kaydedilir, `utils.record_commands`) bulgularla eşleştirir ve bulguyu üreten komutun yeniden çalıştırılabilir
biçimini `extra.repro` alanına yazar; birleştirmede ikinci araçların komutu `extra.merged[].repro` olarak korunur.
Açıklama metinleri bulgu başına saklanmaz, `evidence.explain` ile istek anında üretilir (`/api/findings/{id}/evidence`).
`extra` parmak izine girmez.

### 3.5 Uyumluluk değerlendirmesi (`standards/`)

`catalog.yaml` 10 standart için kontroller tanımlar (MISRA C:2012, CERT C, CWE, ISO/IEC 12207, ISO/IEC 25010,
EN 50716, EN 50126, IEC 61508, AQAP-2210, IEC 62443). Kontrol türleri:

| Tür | Karar |
|---|---|
| `findings` | Seçicilere (tür, CWE, kural, önem) uyan aktif bulgu yoksa *uygun*; varsa *uygun değil* veya *uyarı*. Gerekli analizör çalışmadıysa *değerlendirilmedi*. |
| `metric` | Ölçülen metrik eşikle karşılaştırılır (örn. CCN ≤ 15, tekrar ≤ %5, RAM ≤ %90). |
| `analyzer` | Belirli bir analizin yapılmış olması (örn. statik stack analizi, SBOM). |
| `manual` | Araçla doğrulanamayan gereksinim (süreç, belge, gözden geçirme). Arayüzden kanıt/gerekçeyle *uygun* / *uygun değil* / *kapsam dışı* olarak işaretlenir; işaretlenene kadar *manuel inceleme bekliyor*. |

MISRA için ayrıca kural matrisi üretilir: her kural için kategori (zorunlu/gerekli/tavsiye), ihlal sayısı,
sapma (`esqa-deviation`) sayısı ve otomatik kontrol edilebilirlik. Standart uyum yüzdesi yalnızca *karara
bağlanmış* kontrollerden hesaplanır; *değerlendirilmedi* ve *manuel bekleyen* sayılmaz ama ayrı gösterilir.

> Bu değerlendirme bir **ön denetim aracıdır**; sertifikasyon veya uygunluk beyanı değildir. Bkz.
> [01-standartlar-arastirmasi.md](01-standartlar-arastirmasi.md) §"Otomatik analizin sınırları".

---

## 4. Veri modeli

### 4.1 `Finding`

| Alan | Açıklama |
|---|---|
| `fingerprint` | Kararlı kimlik (§5.3); triage ve baseline eşlemesi bununla yapılır |
| `tool`, `rule_id` | Kaynak araç ve normalize kural kimliği (`cppcheck:nullPointer`, `esqa:api.gets`, `misra-c2012-17.7` ...) |
| `category`, `kind` | Kaba kategori (quality/security/memory/architecture) ve ince tür (`buffer-overflow`, `data-race` ...) |
| `severity`, `confidence` | critical/high/medium/low/info; high/medium/low |
| `location`, `related`, `function` | Dosya:satır:sütun, ilişkili konumlar (veri akışı yolu), fonksiyon |
| `cwe`, `standards` | CWE listesi; `{ "MISRA-C:2012": ["Rule 21.6"], "CERT-C": ["STR31-C"] }` |
| `recommendation`, `snippet` | Düzeltme önerisi; kod parçası |
| `third_party`, `suppressed`, `suppression_reason` | Etkinlik durumu |
| `triage`, `triage_comment` | open / confirmed / false_positive / accepted_risk / wont_fix / fixed |
| `baseline_state` | new / existing / fixed |
| `also_reported_by`, `extra` | Birleştirilen diğer kaynaklar; araca özgü ek veri |

Bir bulgu **aktiftir** ⇔ birinci taraf, bastırılmamış ve triage durumu dışlayıcı değil (yanlış pozitif, kabul
edilen risk, düzeltilmeyecek). *Düzeltildi* dışlayıcı değildir: araç bulguyu hâlâ raporluyorsa düzeltme
doğrulanmamıştır ve bulgu aktif kalır; gerçekten düzeltilen bulgu sonraki analizde baseline karşılaştırmasında
*fixed* olarak görünür. Skor, kapı ve uyumluluk yalnız aktif bulguları kullanır.

`title` en fazla 160 karakterdir; uzun araç mesajları kelime sınırında kısaltılıp "…" ile biter, tam metin
`message` alanında kalır.

### 4.2 `RunResult`

Çalıştırma kimliği, proje, git bilgisi (commit, dal, yazar, kirli çalışma ağacı), araç durumları (`ToolStatus`:
sürüm, çalıştı mı, süre, bulgu sayısı, notlar, hata), bulgular, düzeltilenler, metrikler, uyumluluk, skor, özet,
yapılandırma anlık görüntüsü, günlük. JSON olarak tamamen taşınabilir: `esqa report <run.json>` / `/api/runs/import`.

### 4.3 Veritabanı şeması (`storage/db.py`)

```mermaid
erDiagram
  projects ||--o{ runs : ""
  runs ||--|| run_blobs : "tam RunResult (sıkıştırılmış JSON)"
  runs ||--o{ findings : "sorgulanabilir kopya"
  projects ||--o{ triage : "parmak izi başına güncel karar"
  projects ||--o{ triage_events : "değişmez denetim izi"
  projects ||--o{ manual_reviews : "standart/kontrol başına"
  esqa_meta {
    string key
    string value
  }
```

* `runs` özet sütunları (skor, önem sayıları, RAM/Flash, git) trend ve listeleme sorgularını blob açmadan karşılar.
* `findings` tablosu filtreleme/sayfalama/arama içindir; tam veri `run_blobs`'tadır.
* **Şema yükseltme:** başlangıçta `upgrade_schema` eksik tablo, sütun ve indeksleri ekler (yalnız eklemeli değişiklik)
  ve `esqa_meta.schema_version`'ı günceller. Veritabanı daha yeni bir esqa sürümüne aitse açılış reddedilir
  (`SchemaTooNewError`) – eski bir sürümün yeni şemayı bozması engellenir.
* SQLite WAL kipinde çalışır (eşzamanlı okuma + tek yazıcı); çok kullanıcılı kurulumlar için PostgreSQL.

---

## 5. Git entegrasyonu ve karşılaştırma

### 5.1 Baseline çözümü (`service.resolve_baseline`)

| Belirteç | Anlam |
|---|---|
| `auto` | Aynı dalın son tamamlanmış analizi; yoksa ana dalınki |
| `none` | Karşılaştırma yok (tüm bulgular "yeni" sayılmaz, `baseline_state` boş) |
| `<run-id>` / `<run.json>` | Belirli analiz |
| `branch:<dal>` | O dalın son analizi (yerel veritabanı veya `--server`) |
| `git:<ref>` | `<ref>` ile HEAD'in **merge-base**'i geçici bir `git worktree`'de aynı yapılandırmayla analiz edilir; sonuç `.esqa/baselines/<sha>-<anahtar>.json` olarak önbelleğe alınır (anahtar: yapılandırma özeti, esqa sürümü, analizör seçimi) |

`git:` yöntemi birleştirme isteklerinde en doğrusudur: hedef dal ilerlemiş olsa bile yalnızca **bu dalın getirdiği**
bulgular yeni sayılır. Referans bulunamazsa (sığ klon) kayıtlı geçmişe düşer ve uyarı verir.

**Karşılaştırma kapsamı.** Her bulgu, onu üreten analizörün adını taşır (`extra.analyzer`). Birleşmiş bulgular için
bu ad `extra.merged[].analyzer` içinde tutulur. `uncompared_analyzers(head.tools, base.tools)` iki tarafta
çalışmış (`ran`) analizörleri karşılaştırır ve iki küme döndürür: yalnız bu analizde çalışanlar ve yalnız baseline'da
çalışanlar. `diff_baseline` bu kümeleri şöyle kullanır:

* Yalnız birinci kümedeki analizörlerin raporladığı bulgulara `baseline_state = "uncompared"` verir.
* Yalnız ikinci kümedekilerin raporladığı baseline bulgularını "düzeltildi" listesine koymaz.

Böylece baseline worktree'sinde bulunmayan bir CodeQL SARIF'i ya da baseline'da başarısız olmuş bir derleme, araca
ait bütün bulguları "yeni" (birleştirmeyi engelleyen) veya "düzeltildi" göstermez. Analizör adı taşımayan eski
kayıtlar eskisi gibi karşılaştırılır. Aynı kural `compare` komutunda ve `/api/compare` uç noktasında da uygulanır.

### 5.2 Commit bazlı izleme

* `post-commit` kancası her commit'i arka planda analiz eder (`.esqa/last-hook.log`); `pre-push` kancası upstream
  dalın merge-base'ine göre (`git:@{u}`) kalite kapısını değerlendirir ve kapı başarısızsa push'u engeller
  (`esqa install-hook`; acil durumda `git push --no-verify`).
* Sunucu webhook'u (GitHub `push`/`pull_request`, GitLab Push/Merge Request Hook) yönetilen klonu ilgili commit'e
  çeker ve analiz eder; MR olaylarında baseline `git:origin/<hedef>` olur.
* Her analiz commit, dal, yazar ve tetikleyiciyle (`cli`, `ci`, `webhook`, `manual`, `hook`) saklanır; Geçmiş
  sayfası dal filtresi ve iki analiz karşılaştırması sunar.
* Git bilgisi yalnızca proje dizini bir depo tarafından gerçekten izleniyorsa alınır: dizin deponun kökü olmalı ya
  da depoda izlenen dosyalar içermelidir. Başka bir deponun yok sayılan bir alt dizinindeki proje (ör.
  docker-compose'un `./projects` dizini) o deponun commit'ini, dalını ve `git:<ref>` baseline'ını almaz.

### 5.3 Parmak izi

```
sha1( kural | dosya | fonksiyon | normalize(kaynak satırı) | sıra )[:20]
```

Satır numarası **kullanılmaz**: üstteki kod değiştiğinde bulgu kimliği korunur. Normalizasyon boşlukları sadeleştirir.
Aynı satır metni aynı fonksiyonda birden çok kez geçerse `sıra` ayırt eder. Satırı olmayan proje düzeyi bulgularda
sayılar maskelenmiş başlık kullanılır (bellek yüzdesi değişince kimlik değişmesin). Araçlar arası birleştirmede
ikincil kaynakların kimlikleri `alt_fingerprints` olarak saklanır; birincil araç değişse bile baseline eşleşmesi
ve triage kararı korunur. İkincil kimlik, ikincil bulgunun kendi fonksiyon adıyla da hesaplanır, çünkü araçlar
fonksiyon bilgisini farklı verir. Örneğin CodeQL bulgusunda fonksiyon yoktur, `insecure_api` bulgusunda vardır.
Baseline'da tek başına birincil olan bulgu böylece yine eşleşir.

---

## 6. Sunucu

### 6.1 REST API (`api/app.py`)

| Grup | Uç noktalar |
|---|---|
| Sistem | `GET /api/health`, `/api/tools`, `/api/standards`, `/api/rules` (on standardın kural ve maddeleri, Türkçe açıklama; `standards/misra_tr.yaml`, `standards/rules/*.yaml`, `standards/reference.py`), `/api/misra/rules` |
| Projeler | `GET/POST /api/projects`, `GET/PATCH/DELETE /api/projects/{pid}`, `GET/PUT …/config`, `GET …/trend` |
| Analizler | `GET/POST /api/projects/{pid}/runs`, `GET/DELETE /api/runs/{id}`, `POST …/cancel`, `GET …/events` (SSE), `GET /api/runs/active`, `POST /api/runs/import` |
| Bulgular | `GET /api/runs/{id}/findings` (filtre, arama, facet, sayfalama; `misra=8.4` / `cert=ARR30-C` / `cwe=787` bir kurala eşlenen bulgular), `GET …/fixed`, `GET /api/findings/{fid}` |
| Yapay zekâ önerisi | `GET /api/ai/status`, `POST /api/findings/{fid}/ai-fix` (öneri), `POST …/ai-fix/verify` (projenin kopyasında derleme + analiz), `POST …/ai-fix/apply` (yalnız doğrulanmış öneriyi, dosya değişmediyse yazar). Model yalnız loopback adresindeki Ollama'dır (`esqa/aifix.py`). |
| Triage | `POST/GET /api/projects/{pid}/triage` (gerekçesiz dışlama → 422) |
| Kaynak | `GET /api/runs/{id}/files`, `GET …/source` (yol geçişi engelli) |
| Uyumluluk | `GET /api/runs/{id}/compliance`, `POST/GET/DELETE /api/projects/{pid}/reviews…` |
| Karşılaştırma | `GET /api/compare?base=&head=` |
| Raporlar | `GET /api/runs/{id}/report.{html,pdf,json,sarif,cyclonedx,gitlab,junit,csv,md}` |
| Webhook | `POST /api/webhooks/{pid}/{token}` (GitHub HMAC-SHA256 imzası / GitLab token) |

Etkileşimli API belgesi `/api/docs`, OpenAPI şeması `/api/openapi.json` adresindedir.

### 6.2 İş kuyruğu (`api/jobs.py`)

* `JobManager` bir `ThreadPoolExecutor` (`ESQA_MAX_PARALLEL_RUNS`) ve **proje başına kilit** kullanır: aynı projenin
  iki analizi sıraya girer (ortak çalışma dizini ve git checkout), farklı projeler paralel çalışır.
* İlerleme olayları (`stage`, `pct`, `message`) abonelere `queue.Queue` ile dağıtılır ve SSE olarak akıtılır; son
  durum veritabanına da yazılır (sayfa yenilense de ilerleme görünür).
* Analizör durumları ayrı bir geri çağrıyla gelir: `RunOptions.on_step` her analizör için `pending`, `running`,
  `done` (bulgu sayısı, süre), `failed`, `unavailable` ya da `skipped` bildirir. Yalnız ana analizin adımları
  izlenir; `git:` baseline analizi ilerlemede `baseline` aşaması olarak görünür. İş bunları `Job.steps`'te plan
  sırasıyla, son 15 mesajı da `Job.recent`'te tutar. Her SSE olayı (`progress`, `step`, `done`) bu anlık durumu
  (`steps`, `recent`, `elapsed_s`) taşır. Yeni abone önce tam anlık durumu alır, sonra akışa katılır.
* Git projesi `defer_clone` ile eklenirse istek yalnız `git ls-remote` ile adresi ve dalı denetler; klon ilk
  analizin `prepare` adımında yapılır ve `checkout` aşaması olarak ilerlemede görünür. Git komutları
  `GIT_TERMINAL_PROMPT=0` ile çalışır: kimlik bilgisi yoksa sunucu beklemez, hata verir. Mesajlardaki depo
  adresinden `kullanıcı:şifre@` kısmı çıkarılır.
* Sunucu yeniden başlarsa yarıda kalan analizler başlangıçta `failed` ("interrupted (server restart)") olarak işaretlenir.
* Yönetilen klonlar `ESQA_WORKSPACE/<proje>` altındadır: `git clone --no-tags` → `fetch --prune` →
  `checkout --force --detach` → `submodule update --init --recursive`.

### 6.3 Önbellek

Tam `RunResult` blob'dan açılıp triage/manuel incelemelerle tazelenir; sonuç `(run_id, proje sürümü)` anahtarıyla
LRU önbellekte tutulur. Triage veya inceleme değiştiğinde projenin sürümü artar ve önbellek kendiliğinden geçersizleşir.

---

## 7. Skor ve kalite kapısı

* **Skor (`scoring.py`):** ceza = Σ ağırlık(önem) × çarpan(güven) (yalnız aktif bulgular); kategori skoru
  `100·e^(−ceza/KLOC/ölçek)`; bellek skoru eşik aşımında ×0.85 / ×0.6; uyumluluk = karara bağlanan kontrollerin
  geçme oranı ortalaması (yoksa ağırlığı dağıtılır); genel = ağırlıklı ortalama (güvenlik .30, kalite .25, bellek .15,
  mimari .15, uyumluluk .15); açık kritik güvenlik bulgusu genel skoru 59'la sınırlar. Ayrıntı ve gerekçe:
  [03-kullanim-kilavuzu.md §9](03-kullanim-kilavuzu.md).
* **Kalite kapısı (`gate.py`):** `only_new` açık ve baseline varsa yalnızca yeni bulgular (`new` kipi), aksi halde
  tümü (`total` kipi) sayılır. Koşullar: önem başına azami sayı (`max_new`), baseline'dan bağımsız toplam sınır
  (`max_total`), gizli bilgi (`block_on_secrets`, kipteki havuz üzerinden), asgari skor, RAM/Flash yüzdesi, döngüsel
  bağımlılık. Kapı sonucu CLI çıkış kodu (`1`), SARIF/JUnit/GitLab raporları ve MR yorumu olarak
  yayılır.

---

## 8. Raporlama

| Biçim | Üretici | Not |
|---|---|---|
| HTML | Jinja2 şablonu (`report.html.j2`) | Tek dosya, JavaScript'siz, grafikler satır içi SVG; denetim arşivine uygun |
| PDF | Aynı HTML → WeasyPrint | A4, sayfa altbilgisi (proje · commit · sürüm), bölüm sonu kırılımları |
| JSON | `RunResult` | Tam veri; yeniden içe aktarılabilir |
| SARIF 2.1.0 | `to_sarif` | GitHub code scanning / Azure DevOps; araç başına `run`, `partialFingerprints`, bastırmalar `suppressions[]` ile; şema doğrulamalı test |
| CycloneDX 1.5 | `sbom` analizörü | Bileşen + `vulnerabilities[]`; şema doğrulamalı test |
| GitLab Code Quality | `to_gitlab` | MR diff görünümü |
| JUnit XML | `to_junit` | Kapı koşulları test vakası olarak |
| CSV, Markdown | `to_csv`, `to_markdown` | Tablo işleme; PR/MR özet yorumu |

---

## 9. Web arayüzü

React 19 + TypeScript, TanStack Query (önbellek/yeniden deneme), React Router 7, Tailwind CSS 4, Recharts
(grafikler), Cytoscape (modül bağımlılık grafiği). Derlenmiş çıktı Python paketine (`esqa/web`) gömülür; sunucu
SPA'yı aynı kökten sunar (ayrı web sunucusu gerekmez).

| Sayfa | İçerik |
|---|---|
| Projeler | Kayıt (yerel dizin / git URL), son skor, analiz başlatma |
| Gösterge Paneli | Skor kadranı ve alt skorlar, önem dağılımı, kalite kapısı (merge kontrolü), kalite ve bulgu trendi, bellek doluluğu, standart uyumu özeti, kritik/yüksek bulgular |
| Kod Kalitesi | Karmaşıklık dağılımı, en karmaşık fonksiyonlar, MISRA ihlalleri, derleyici uyarıları, tekrar |
| Mimari | Modül bağımlılık grafiği, döngüler, Martin metrikleri, global değişkenler |
| Bellek & Performans | RAM/Flash bölgeleri, modül/sembol dağılımı, en kötü stack zincirleri, FreeRTOS görev tablosu, CPU yükü |
| Güvenlik | CWE grupları, gizli bilgiler, SBOM, bağımlılık zafiyetleri |
| Standart Uyumu | 10 standart × kontrol, MISRA matrisi, manuel inceleme kaydı |
| Bulgular | Filtre/arama/facet, ayrıntı, kaynak görüntüleyici, triage |
| Geçmiş | Commit/analiz başına skor ve bulgu geçmişi, dal filtresi, iki analizi seçip karşılaştırma (yeni/düzeltilen bulgular, metrik farkları) |
| Raporlar | PDF/HTML/JSON/SARIF/CycloneDX/GitLab/JUnit/CSV/MD indirme; CI/CD ve Git entegrasyon talimatları |
| Ayarlar | Proje bilgileri ve webhook URL'si, `esqa.yml` düzenleme (kaydetmeden önce doğrulanır), sunucudaki araçlar ve sürümleri, proje silme |

---

## 10. Güvenlik tasarımı

**Tehdit modeli.** Sunucu kipinde analiz edilen depo içeriği (kaynak, `esqa.yml`, `compile_commands.json`, git
meta verisi) **güvenilmez girdidir**: depoya push yetkisi olan herkes onu belirler. Varlıklar: sunucudaki veritabanı,
API anahtarı, git kimlik bilgileri, diğer projelerin kaynakları.

| Risk | Önlem |
|---|---|
| `build.command` ile sunucuda kod çalıştırma | `ESQA_BUILD_POLICY` (`manual` varsayılan: webhook tetiklemelerinde çalışmaz; `never`; `always`). Atlanma nedeni araç tablosunda görünür. |
| Derleyici/araç argümanlarıyla kod yükleme (`-fplugin`, `-wrapper`, `-specs`, `--addon=x.py`) | `compile_commands.json`'dan yalnız `-I`, `-D`, `-std`, `-mcpu/-mthumb/-mfpu/-mfloat-abi`; `esqa.yml` araç argümanları `core/argpolicy.py` izin listelerinden geçer, reddedilenler not edilir. Derleyiciler `PATH`'ten çözülür, depodan değil. |
| Git argüman enjeksiyonu | Referans adları doğrulanır (`-` ile başlayamaz, `..`, boşluk, kabuk karakteri yok); `git clone/checkout` çağrılarında `--` ayırıcısı. |
| Yerel dosya sistemine erişim | Yerel proje yolları ve `file://` / mutlak yol depo URL'leri `ESQA_ALLOWED_ROOTS` ile sınırlı; kaynak görüntüleyici proje kökü dışına çıkamaz (`safe_relpath`, sembolik bağlar dahil). |
| Yetkisiz API kullanımı | `ESQA_API_TOKEN` (sabit zamanlı karşılaştırma); anahtarsız ve loopback dışı dinlemede başlangıç uyarısı. |
| Sahte webhook | Proje başına gizli yol anahtarı + GitHub HMAC-SHA256 imzası / GitLab token doğrulaması; 25 MB yük sınırı. |
| Gizli bilgilerin raporlarla sızması | gitleaks bulgularında değer maskelenir; raporlar yalnız bulgu satırını ve ±2 satırı içerir. |
| Rapor üretirken dosya okuma veya iç ağa istek (SSRF) | HTML şablonu Jinja otomatik kaçışlıdır ve dış kaynak içermez. PDF oluşturucu (WeasyPrint) yalnız `data:` URI yükleyen bir URL alıcısıyla çalışır; `file://`, `http(s)://` reddedilir. |
| Araçların dışarıya bağlanması | Bütün araç süreçleri `SEMGREP_ENABLE_VERSION_CHECK=0` ve `SEMGREP_SEND_METRICS=off` ortamıyla başlatılır (`core/utils.run_cmd`). OSV.dev sorgusu yalnız açıkça etkinleştirilince yapılır. Depo CI'ındaki Docker duman testi analizi `--network none` ile çalıştırır. |
| Kaynak tüketimi | Analizör başına zaman aşımı, proje başına tek analiz, `ESQA_MAX_PARALLEL_RUNS`. |

**Dağıtım önerisi:** sunucuyu Docker imajında (root olmayan kullanıcı, uid 10001), salt okunur git kimlik bilgisiyle,
TLS sonlandıran ters vekilin arkasında çalıştırın. CI kipinde (`esqa ci`) bu sorunların çoğu yoktur: CI işi zaten
depo kodunu çalıştırır ve sunucu varlıklarına erişmez.

---

## 11. Genişletme

### 11.1 Yeni analizör

```python
# backend/esqa/analyzers/my_check.py
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register


@register
class MyCheck(Analyzer):
    name = "my_check"                # esqa.yml: analyzers: { my_check: true }
    title = "Örnek kontrol"
    category = Category.QUALITY
    after = ("architecture",)        # kod modelini kullanacaksa
    executable = None                # harici program gerekiyorsa adı

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        for f in self.project.sources():
            for no, text in enumerate(self.project.lines(f.rel), 1):
                if "TODO" in text:
                    out.findings.append(self.finding(
                        rule_id="esqa:my.todo", title="Tamamlanmamış kod", message=text.strip(),
                        file=f.rel, line=no, severity="low", kind="maintainability",
                        confidence=Confidence.HIGH, recommendation="İşi tamamlayın veya bir kayıt açın."))
        out.metrics = {"files": len(self.project.sources())}
        return out
```

Modülü `analyzers/load_builtin.py` listesine ekleyin. Bulgu `kind` değeri bilgi tabanında yoksa `KIND_ADVICE` ve
`KIND_DEFAULT_SEVERITY` sözlüklerine ekleyin; standart eşlemesi gerekiyorsa `catalog.yaml`'daki ilgili kontrolün
seçicisine türü ekleyin.

### 11.2 Diğer genişletme noktaları

| Ne | Nerede |
|---|---|
| Araç kuralı sınıflandırması | `knowledge.py` (`CPPCHECK_IDS`, `CLANG_TIDY`, `GCC_OPTIONS`) |
| Standart kontrolü | `standards/catalog.yaml` (`findings` / `metric` / `analyzer` / `manual`) |
| Yanlış pozitif kalıbı | `postprocess.options.false_positives` (proje) veya yerleşik liste |
| Semgrep kuralı | `rules/semgrep/` veya `semgrep.options.extra_configs` |
| Zafiyet kaydı | `dependency_vulns.options.extra_db` (aynı JSON biçimi) |
| SBOM bileşen tanıma | `analyzers/sbom.py` imza listesi veya `esqa.yml` → `components:` |
| Rapor biçimi | `reporting/exporters.py` + `cli.FORMATS` + API `report.{fmt}` |

---

## 12. Test ve doğrulama

| Katman | Test |
|---|---|
| Birim | Son işleme, skor/kapı, uyumluluk, zafiyet eşleme, CI sağlayıcıları, argüman izin listeleri |
| Kural paketi | `tests/data/semgrep/embedded-c.c` – her semgrep kuralı için en az bir pozitif örnek (`// ruleid:`) ve düzeltilmiş yanlış pozitifler (`// ok:`); açıklamasız yeni eşleşme testi kırar |
| Entegrasyon | Git baseline (gerçek depo + worktree), CLI çıkış kodları, REST API (SQLite **ve** PostgreSQL), şema yükseltme |
| Biçim | SARIF 2.1.0 ve CycloneDX 1.5 resmi JSON şemalarıyla doğrulama; JUnit/GitLab/CSV/MD/HTML/PDF üretimi |
| Doğruluk | `samples/demo-firmware` – 46 bilinçli hata + statik analizin kapsamı dışındaki 4 bilinen sınır (`known_limits`, orana dahil değil; `expected_findings.yaml`); hedef: geri çağırma %100, sınıflandırılmamış yüksek bulgu 0, temiz dosyalarda orta ve üzeri bulgu 0 (`pytest --run-slow`, CI'da `esqa evaluate --min-recall 100`) |
| İmaj | Docker imajında `esqa doctor` + örnek proje üzerinde uçtan uca analiz |

Depo CI'ı (`.github/workflows/ci.yml`) bunların hepsini çalıştırır.

---

## 13. Bilinen sınırlamalar

* Statik stack analizi dolaylı çağrıları (fonksiyon işaretçileri) yalnızca kod modelinin çözebildiği kadar izler;
  çözülemeyenler "sınırsız/belirsiz" olarak raporlanır, tahmin edilmez.
* CPU zamanlaması statik olarak WCET düzeyinde hesaplanmaz; CPU yükü ve görev çalışma süreleri hedeften alınan
  `vTaskGetRunTimeStats()` / JSON dökümüyle değerlendirilir.
* MISRA denetimi cppcheck eklentisinin kapsadığı kurallarla sınırlıdır (karar verilemeyen kurallar matriste
  "otomatik kontrol edilemez" görünür); resmi MISRA uyumluluğu için nitelikli bir araç ve uyumluluk özeti gerekir.
* Zafiyet eşleme sürüm başlığına dayanır; yamalanmış ama sürümü değişmemiş kopyalar yanlış pozitif üretebilir
  (`dependency_vulns.options.ignore` ile gerekçeli kapatılır).
* Analiz sonuçları standartlara uygunluğu **kanıtlamaz**; mühendislik değerlendirmesine girdi sağlar.
