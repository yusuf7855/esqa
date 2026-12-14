# esqa – Embedded Software Quality & Security Analyzer

C/C++ gömülü yazılım projeleri (STM32 / Cortex-M, FreeRTOS, çıplak donanım) için **kod kalitesi, yazılım mimarisi,
bellek/performans ve siber güvenlik** analizlerini tek bir platformda birleştiren, sonuçları standartlara
(MISRA C:2012, SEI CERT C, CWE, ISO/IEC 12207, ISO/IEC 25010, EN 50716, EN 50126, IEC 61508, AQAP-2210, IEC 62443)
eşleyen ve Git/CI süreçlerine kalite kapısı olarak bağlanan analiz uygulaması.

> **Önemli:** esqa'nın ürettiği sonuçlar, skorlar ve standart eşlemeleri *değerlendirme kanıtıdır*; bir yazılımın
> herhangi bir standarda veya güvenlik gereksinimine uygun olduğunu **tek başına kanıtlamaz**. Uygunluk beyanı;
> gereksinim izlenebilirliği, test, kod incelemesi, bağımsız değerlendirme ve ilgili standardın istediği diğer
> faaliyetlerle birlikte verilir.

## Neler yapar?

| Alan | esqa'nın yaptığı |
|---|---|
| **Kod kalitesi** | cppcheck (+ MISRA C:2012 eklentisi), clang-tidy / Clang Static Analyzer, GCC uyarıları ve `-fanalyzer`, döngüsel karmaşıklık ve fonksiyon metrikleri (lizard), kod tekrarı (tanımlayıcı normalizasyonlu klon tespiti), ölü kod |
| **Mimari** | Modül/katman bağımlılık grafiği, döngüsel bağımlılıklar (include ve çağrı düzeyinde), fan-in/fan-out, katman ihlalleri, global değişken erişimi, kullanılmayan fonksiyonlar |
| **Bellek ve performans** | ELF/map ile RAM/Flash bölge kullanımı, en büyük semboller, fonksiyon bazında stack (`-fstack-usage` + çağrı grafiği), **FreeRTOS görev stack'i** yeterlilik analizi (en kötü yol, marj), kesme stack'i, heap kullanımı |
| **Güvenlik** | Buffer/integer overflow, güvensiz API'ler, format string, protokol verisi doğrulama (taint), sabit kodlu kimlik bilgileri ve sırlar (semgrep + gitleaks), zayıf kripto, görev/ISR veri yarışları ve ISR'de bloklayan çağrılar, **SBOM (CycloneDX 1.5)** ve gömülü bileşen zafiyet eşleme (CVE); **CodeQL** ve SARIF üreten diğer araçların (Polyspace, Coverity, PC-lint …) sonuçlarının içe aktarılması |
| **Standart uyumluluğu** | 10 standart için kontrol listesi (otomatik + manuel), MISRA C:2012 kural matrisi, MISRA Compliance:2020 sapma kayıtları ve **kural yeniden kategorilendirme planı (GRP)** |
| **Bulgu yönetimi** | Araçlar arası birleştirme, kararlı parmak izi, satır içi bastırma/sapma, süreli bastırma, triage (denetim izli), yanlış pozitif kalıpları |
| **Git ve CI/CD** | Commit/dal bazlı analiz, baseline karşılaştırma (yalnızca yeni bulgular), kalite kapısı ile merge engelleme, GitHub/GitLab/Jenkins/Azure/Bitbucket için `esqa ci`, PR/MR yorumları, SARIF, GitLab Code Quality, JUnit |
| **Arayüz ve raporlar** | Tek arayüz: Genel Bakış, Kod Kalitesi, Mimari, Bellek, Güvenlik, Standartlar, Geçmiş ve Raporlar; PDF / HTML / JSON / SARIF / CycloneDX / CSV / Markdown raporları |

![Genel Bakış: Crazyflie analizi](docs/img/overview.png)

*Genel Bakış, Crazyflie (`2231bbf`) analizi. Proje derlenmeden analiz edildiği için RAM/Flash boştur;
bellek sayfası ve diğer ekranlar için [kullanım kılavuzu, bölüm 7](docs/03-kullanim-kilavuzu.md#ekran-görüntüleri).*

![Bellek Analizi: örnek proje](docs/img/memory.png)

*Bellek Analizi, derlenen örnek proje (`samples/demo-firmware`): bölge doluluğu, modül bazında RAM/Flash,
FreeRTOS görevlerinin gerekli stack'i (en derin çağrı zinciri + bağlam kaydı) ve `logger` görevindeki taşma riski.*

## Hızlı başlangıç

### Docker (önerilen)

```bash
docker build -t esqa:1.0.0 .
```

Bir firmware dizinini komut satırından analiz etmek (raporlar `./.esqa/reports` altına yazılır):

```bash
docker run --rm -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" -e HOME=/tmp esqa:1.0.0 analyze . --format html,pdf,sarif
```

Web arayüzü ve API ile sunucu olarak çalıştırmak:

```bash
export ESQA_API_TOKEN=$(openssl rand -hex 24)
```

```bash
docker compose up -d --build
```

Ardından `http://localhost:8000` adresini açın. Ayrıntılar: [Kurulum Kılavuzu](docs/02-kurulum.md).

### Python paketi

```bash
pip install "./backend[pdf]"
```

```bash
esqa doctor
```

```bash
esqa analyze samples/demo-firmware
```

`esqa doctor` hangi harici aracın (cppcheck, clang-tidy, arm-none-eabi-gcc, semgrep, gitleaks …) kurulu olduğunu
gösterir; eksik araçların analizleri atlanır ve raporda nedeni belirtilir.

### CI'da kalite kapısı

```bash
esqa ci .
```

`esqa ci` CI sağlayıcısını otomatik tanır, hedef dalın merge-base'ini baseline olarak analiz eder, yalnızca **yeni**
bulguları kalite kapısına sokar, PR/MR'a özet yorum yazar ve kapı başarısızsa 1 ile çıkar (merge engellenir).
Hazır şablonlar: [`ci/`](ci/) · Rehber: [CI/CD Entegrasyonu](docs/05-ci-cd-entegrasyonu.md).

## Doğruluk

Analiz doğruluğu, bilerek hatalı yazılmış bir STM32F767 / FreeRTOS projesi ([`samples/demo-firmware`](samples/demo-firmware))
üzerinde ölçülür. 46 kasıtlı hatanın her biri kaynakta işaretlidir ve beklenen hata sınıfıyla eşleşen bir bulgu
olmadan tespit sayılmaz:

| Ölçüt | Sonuç |
|---|---|
| Kasıtlı hata (şartnamedeki 8 örnek sınıfın tamamı + güvenlik/protokol/kodlama standardı) | 46 / 46 tespit |
| Temiz referans modüllerde orta ve üzeri bulgu | 0 |
| Statik analizin kapsamı dışındaki hatalar (mantık/birim, kilit sırası, zamanlama, sıra numarası taşması) | 4 / 4 **tespit edilemedi** – nedenleri ve doğru doğrulama yöntemi raporda |

Tam rapor (dosya, satır, açıklama, önem, önerilen çözüm, yanlış pozitif değerlendirmesi):
[docs/accuracy-report.md](docs/accuracy-report.md). Ölçüm `pytest --run-slow` ile regresyon testi olarak da çalışır.

### Gerçek proje

Araç, değiştirilmemiş ve derlenmemiş bir açık kaynak FreeRTOS firmware'i (Bitcraze Crazyflie 2.x, STM32F405, 56,6 KLOC,
50 görev) üzerinde de değerlendirilmiştir: tüm analiz alanları yaklaşık 80 saniyede sonuç üretmiş, yüksek önemli bulguların
bir örneklemi elle doğrulanmış (doğru ve yanlış pozitifler, araçların bulamadığı bir hata) ve değerlendirme sırasında
bulunan eksikler esqa'da genel düzeltmeler olarak giderilmiştir. İkinci proje Klipper'dır: RTOS'suz, 12 mimarili ve
Kconfig kullanan bir MCU firmware'i. İlk denemede analiz bellek yetersizliğiyle durdu; include budama, dış kod ve host
kodu algılama gibi düzeltmelerden sonra sıfır yapılandırmayla 37 saniyede tamamlanıyor. AWDTMS kaynak kodu paylaşılmadığı için AWDTMS
analiz edilmemiştir; analizin AWDTMS üzerinde nasıl yapılacağı adım adım anlatılmıştır:
[docs/06](docs/06-gercek-proje-degerlendirmesi.md).

## Belgeler

| Belge | İçerik |
|---|---|
| [01 – Standartlar araştırması](docs/01-standartlar-arastirmasi.md) | 10 standardın kapsamı, gömülü yazılıma etkisi, otomatik doğrulanabilen ve doğrulanamayan maddeler |
| [02 – Kurulum](docs/02-kurulum.md) | Docker, Linux, Windows, sunucu yapılandırması, internetsiz ortam, sorun giderme |
| [03 – Kullanım kılavuzu](docs/03-kullanim-kilavuzu.md) | `esqa.yml`, analizörler, CLI, arayüz, bulgu yönetimi, skor, kalite kapısı, raporlar |
| [04 – Teknik mimari](docs/04-teknik-mimari.md) | Bileşenler, analiz hattı, veri modeli, skor modeli, güvenlik/tehdit modeli, test stratejisi |
| [05 – CI/CD entegrasyonu](docs/05-ci-cd-entegrasyonu.md) | GitHub Actions, GitLab CI, Jenkins, Azure, Bitbucket; merge engelleme ve karşılaştırma |
| [06 – Gerçek proje değerlendirmesi](docs/06-gercek-proje-degerlendirmesi.md) | AWDTMS analiz rehberi (girdiler, yapılandırma, triage, hedefte doğrulama, kontrol listesi), Crazyflie 2.x (FreeRTOS) ve Klipper (RTOS'suz, 12 mimarili) vaka çalışmaları |
| [07 – Sunum ve doğrulama rehberi](docs/07-sunum-rehberi.md) | Sayfa sayfa gösterim, bir bulgunun kanıtlanması (komutla yeniden üretme, yürütme yolu), örnek hatalar, yanlış alarm itirazı |
| [08 – Arayüz ve kontroller rehberi](docs/08-arayuz-ve-kontroller-rehberi.md) | Git deposundan proje ekleme, canlı analiz ilerlemesi, her ekran ve göstergenin anlamı ve hesabı, her analizörün ve bulgu türünün neden var olduğu (koddan üretilen kontrol kataloğu) |
| [Doğruluk raporu](docs/accuracy-report.md) | Örnek projede tespit edilen / edilemeyen hatalar ve nedenleri |

## Depo yapısı

```
backend/            Python paketi: analiz motoru, CLI, REST API, raporlama, testler
  esqa/analyzers/   araç sarmalayıcıları ve yerleşik analizörler
  esqa/standards/   standart kataloğu, MISRA/CERT bilgi tabanı, uyumluluk değerlendirmesi
  esqa/rules/       semgrep kural paketi, bilinen yanlış pozitif kalıpları
  esqa/web/         derlenmiş web arayüzü (frontend/ çıktısı)
  tests/            birim, entegrasyon, biçim ve doğruluk testleri
frontend/           React + TypeScript web arayüzü
samples/            bilinçli hatalı örnek firmware ve referans bulgu listesi
examples/           gerçek projeler (Crazyflie, Klipper) için örnek yapılandırma ve sonuçlar
ci/                 GitHub Actions, GitLab CI ve Jenkins şablonları
docs/               Türkçe kurulum, kullanım, mimari ve CI/CD belgeleri
  docs/img/         arayüz ekran görüntüleri
Dockerfile, docker-compose.yml
```

## Sınırlamalar

* Statik analiz tüm hataları bulamaz; "bulgu yok" hata olmadığını göstermez. Gereksinim/mantık hataları, görevler
  arası kilit sırası, zamanlama bütçesi ve protokol semantiği gibi sınıflar test, ölçüm ve inceleme gerektirir.
* Derlenmeyen veya include/define bilgisi eksik projelerde araçların kapsamı daralır; `compile_commands.json`
  sağlanması önerilir. ELF/map olmadan RAM/Flash ve görev stack analizleri yapılamaz.
* Zafiyet eşleme esqa ile gelen seçilmiş bir veri setine dayanır; güncel tarama için çevrimiçi kaynak
  etkinleştirilmelidir (bkz. kullanım kılavuzu).

## Lisans

`backend/pyproject.toml` ve Docker imaj etiketindeki MIT lisans bilgisi yer tutucudur; dağıtımdan önce kurumun
lisans kararına göre güncellenmelidir. Analiz araçlarının (cppcheck, clang, GCC, semgrep, gitleaks …) kendi
lisansları geçerlidir.
