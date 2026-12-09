# A. Standart Araştırması

Bu belge, şartnamenin **A – Standart Araştırması** maddesinde istenen standartları; amaçları, kapsamları,
gömülü yazılım açısından önemli gereksinimleri ve **otomatik analiz ile ne ölçüde doğrulanabildikleri**
açısından inceler. Her bölümün sonunda esqa'nın o standart için yaptığı kontroller (`esqa/standards/catalog.yaml`)
ve sınırları listelenmiştir.

> **Önemli:** Otomatik analiz sonuçları bir standarda uygunluğu tek başına kanıtlamaz. Araçlar kuralların
> yalnızca *karar verilebilir* (decidable) kısmını denetler. Süreç, dokümantasyon, gereksinim izlenebilirliği,
> bağımsız doğrulama ve sapma (deviation) onayları insan incelemesi ve kayıtlı kanıt gerektirir. esqa bu
> kontrolleri **"manuel inceleme"** olarak ayrı gösterir ve hiçbir zaman "uyumlu" saymaz; araç çalışmadığı
> için denetlenemeyen kontroller de **"değerlendirilmedi"** olarak raporlanır (asla "geçti" değil).

> **Telif notu:** MISRA, CERT, IEC, EN ve ISO metinleri telif hakkı ile korunur. esqa kural metinlerini
> dağıtmaz; yalnızca kural numaralarını ve kendi yazdığımız kısa özetleri kullanır. Denetim yapan kurum,
> standartların lisanslı kopyalarına sahip olmalıdır.

## İçindekiler

1. [Özet karşılaştırma](#1-özet-karşılaştırma)
2. [MISRA C:2012 / MISRA C:2023](#2-misra-c2012--misra-c2023)
3. [SEI CERT C](#3-sei-cert-c-coding-standard)
4. [CWE](#4-cwe--common-weakness-enumeration)
5. [ISO/IEC/IEEE 12207](#5-isoiecieee-12207--yazılım-yaşam-döngüsü-süreçleri)
6. [ISO/IEC 25010](#6-isoiec-25010--ürün-kalite-modeli)
7. [EN 50716](#7-en-50716--demiryolu-yazılımı)
8. [EN 50126](#8-en-50126--demiryolu-rams)
9. [IEC 61508](#9-iec-61508-3--fonksiyonel-emniyet-yazılım)
10. [AQAP-2210](#10-aqap-2210--nato-yazılım-kalite-güvencesi)
11. [IEC 62443](#11-iec-62443-4-1--4-2--endüstriyel-siber-güvenlik)
12. [Analiz tekniği ↔ standart matrisi](#12-analiz-tekniği--standart-matrisi)
13. [Otomasyonun sınırları ve önerilen süreç](#13-otomasyonun-sınırları-ve-önerilen-süreç)

---

## 1. Özet karşılaştırma

| Standart | Tür | Odak | Gömülü projeye etkisi | Otomasyon düzeyi |
|---|---|---|---|---|
| MISRA C:2012/2023 | Kodlama standardı | Dil alt kümesi, tanımsız davranıştan kaçınma | Doğrudan: her C dosyası | **Kısmi** – karar verilebilir kuralların çoğu araçla, GEP/sapma süreci manuel |
| SEI CERT C | Güvenli kodlama standardı | Güvenlik açığına yol açan kodlama hataları | Doğrudan | **Kısmi** – kuralların bir kısmı karar verilemez |
| CWE | Zayıflık sınıflandırması | Ortak dil / sınıflandırma | Bulguların sınıflandırılması | **Tam** (sınıflandırma olarak); tespit, kullanılan araçların kapsamı kadar |
| ISO/IEC/IEEE 12207 | Süreç standardı | Yazılım yaşam döngüsü süreçleri | Dolaylı: süreç kanıtı | **Kanıt** – analiz süreç kanıtı üretir, süreci denetleyemez |
| ISO/IEC 25010 | Kalite modeli | Ürün kalite karakteristikleri | Metrik çerçevesi | **Kısmi** – bakım yapılabilirlik ve kaynak kullanımı ölçülebilir |
| EN 50716 | Sektörel (demiryolu) | Emniyetle ilgili yazılım geliştirme | SIL'e göre teknik seçimi | **Kısmi** – Ek A tekniklerinin statik kısmı |
| EN 50126 | Sektörel (demiryolu) | RAMS süreci | Dolaylı (sistem seviyesi) | **Kanıt** |
| IEC 61508-3 | Fonksiyonel emniyet | Emniyet yazılımı yaşam döngüsü | SIL'e göre teknik seçimi | **Kısmi** – Tablo B.1, B.8, B.9'un statik kısmı |
| AQAP-2210 | Sözleşme ek gereksinimi (NATO) | Yazılım kalite güvencesi | Kayıt ve süreç kanıtı | **Kanıt** |
| IEC 62443-4-1/4-2 | Siber güvenlik | Güvenli ürün geliştirme ve bileşen gereksinimleri | Güvenli kodlama, SBOM, zafiyet yönetimi | **Kısmi** |

**Otomasyon düzeyleri** (katalogdaki `automation` alanı):

* **full** – standardın esqa'nın kullandığı kısmı tamamen otomatik değerlendirilebilir (ör. CWE sınıflandırması).
* **partial** – teknik gereksinimlerin bir bölümü otomatik, geri kalanı manuel inceleme.
* **evidence** – standart bir süreç standardıdır; analiz yalnızca *kanıt* üretir (ör. her commit'te doğrulama yapıldığı).

---

## 2. MISRA C:2012 / MISRA C:2023

**Yayımlayan:** MISRA (Motor Industry Software Reliability Association), Birleşik Krallık.
**Güncel sürümler:** MISRA C:2012 Third Edition, First Revision (2019) + Amendment 2, 3, 4 ve Technical
Corrigendum 2; bunların birleştirilmiş hali **MISRA C:2023**'tür. Uygunluk beyanının nasıl yapılacağını
**MISRA Compliance:2020** belirler.

### Amaç ve kapsam

C dilinin tanımsız (undefined), belirtilmemiş (unspecified) ve uygulamaya bağlı (implementation-defined)
davranışlarından kaçınan, okunabilir ve doğrulanabilir bir **dil alt kümesi** tanımlar. Otomotiv kökenlidir ancak
demiryolu (EN 50716), savunma, havacılık ve medikal alanda kodlama standardı olarak fiilen zorunludur.

### Yapı

* **Yönergeler (guidelines):** *Directive* (Dir – süreç / tasarım gereksinimleri, çoğu karar verilemez) ve
  *Rule* (koda doğrudan uygulanan kurallar).
* **Kategoriler:**
  * **Mandatory** – asla ihlal edilemez, sapma kabul edilmez.
  * **Required** – yalnızca onaylı, gerekçeli **sapma kaydı** ile ihlal edilebilir.
  * **Advisory** – iyi uygulama; uyulmaması gerekçelendirilir veya kuruluşça "disapplied" ilan edilir.
* **Karar verilebilirlik:** *Decidable* kurallar bir araçla kesin olarak denetlenebilir; *undecidable* kurallar
  (ör. Rule 1.3 tanımsız davranış, Rule 17.2 özyineleme – dolaylı çağrılar varken) için araçlar yaklaşık sonuç verir.
* **Analiz kapsamı:** *Single Translation Unit* veya *System* (tüm program) – örneğin kullanılmayan fonksiyonlar
  (Rule 2.1/2.2, 8.7) sistem seviyesinde analiz gerektirir.

### MISRA Compliance:2020'nin istedikleri

1. **Guideline Enforcement Plan (GEP):** Her kuralın hangi araçla / hangi incelemeyle denetlendiği.
2. **Guideline Re-categorization Plan (GRP):** Advisory kuralların kuruluşça Required'a yükseltilmesi veya
   "disapplied" yapılması.
3. **Sapma kayıtları (deviation records):** Kural, yer, gerekçe, risk değerlendirmesi, onaylayan kişi.
4. **Uygunluk özeti (Guideline Compliance Summary):** Her kural için *compliant / deviations / violations / disapplied*.
5. **Adopted code:** Üçüncü taraf kodun (HAL, RTOS) uygunluk durumu ayrıca belirtilir.

### Gömülü yazılım açısından kritik kurallar (örnekler)

| Kural | Konu | Neden önemli |
|---|---|---|
| Dir 4.1 | Çalışma zamanı hatalarının en aza indirilmesi | Taşma, sıfıra bölme, NULL, dizi sınırı |
| Dir 4.12 / Rule 21.3 | Dinamik bellek kullanılmaz | Parçalanma, deterministik olmayan zamanlama |
| Rule 17.2 | Özyineleme yok | Stack tüketimi statik olarak sınırlanamaz |
| Rule 2.1, 2.2 | Erişilemeyen / ölü kod yok | İzlenebilirlik, test kapsamı |
| Rule 10.x | Essential type modeli | Örtük dönüşüm kaynaklı hatalar |
| Rule 11.x | İşaretçi dönüşümleri | Hizalama, tip güvenliği; 11.4 donanım yazmaç erişiminde sapma gerektirir |
| Rule 21.6 | Standart G/Ç kütüphanesi kullanılmaz | `printf` vb. büyük stack/heap kullanımı |
| Rule 8.4/8.7 | Görünürlük, `static` kullanımı | Modülerlik |

### Otomatik doğrulanabilirlik

* **Otomatik:** Karar verilebilir kuralların büyük çoğunluğu. esqa'da `cppcheck --addon=misra` (MISRA C:2012
  kurallarının büyük kısmı), GCC / clang-tidy uyarıları (çekirdek kurallar) ve esqa'nın kendi analizörleri
  (özyineleme – çağrı grafiğinden, dinamik bellek, ölü kod) kullanılır.
* **Manuel:** GEP, sapma onay süreci, karar verilemez kuralların bir kısmı, belgelendirme yönergeleri
  (Dir 1.1, Dir 3.1 gereksinim izlenebilirliği vb.).

### esqa'daki karşılığı

| Kontrol | Tür | İçerik |
|---|---|---|
| `misra.mandatory` | bulgu | Mandatory kural ihlali sayısı = 0 |
| `misra.required` | bulgu | Açık Required ihlali yok (sapmalar *deviated* sayılır) |
| `misra.advisory` | bulgu (uyarı) | Advisory ihlalleri – başarısızlık yerine uyarı |
| `misra.dir4.1`, `misra.dir4.12`, `misra.rule17.2`, `misra.rule2.1` | bulgu | Belirli yönerge/kurallar |
| `misra.gep`, `misra.deviations`, `misra.adopted` | manuel | Compliance:2020 süreç gereksinimleri |

Ek olarak **MISRA uyum matrisi** her kural için *compliant / violated / deviated / manual / not evaluated*
durumunu, denetleyen aracı ve kategori bazında sayıları gösterir (Standartlar sayfası ve raporlar).
Sapmalar koda `/* esqa-deviation(Rule 11.4): gerekçe */` biçiminde veya `esqa.yml` `suppressions` bölümünde
yazar/geçerlilik tarihi ile kaydedilir.

**Sınırlar:** cppcheck MISRA eklentisi bazı kuralları desteklemez veya yaklaşık denetler (ör. essential type
hesaplamasında integer promotion sonrası tip kullanması – bkz. [doğruluk raporu](accuracy-report.md)'ndaki Rule 10.8
yanlış pozitifi). Resmî MISRA uygunluk beyanı için nitelikli (qualified) bir MISRA aracı ve GEP gerekir.

---

## 3. SEI CERT C Coding Standard

**Yayımlayan:** Carnegie Mellon University Software Engineering Institute (SEI) CERT birimi.
**Sürüm:** 2016 Edition (wiki üzerinde güncellenmeye devam eder).

### Amaç ve kapsam

Güvenlik açığına yol açabilecek kodlama hatalarını önlemeye yönelik **kurallar (rules)** ve
**öneriler (recommendations)**. MISRA'dan farkı: dil alt kümesi değil, *güvenlik* odaklıdır; C11 dahil tam dili kapsar.

### Yapı

* Kategoriler: PRE (önişlemci), DCL (bildirimler), EXP (ifadeler), INT (tamsayılar), FLP (kayan nokta), ARR (diziler),
  STR (dizgiler), MEM (bellek yönetimi), FIO (G/Ç), ENV, SIG (sinyaller), ERR (hata işleme), CON (eşzamanlılık),
  MSC (çeşitli), POS (POSIX), WIN.
* Her kural için **risk değerlendirmesi**: önem (severity) × olasılık (likelihood) × düzeltme maliyeti
  (remediation cost) → öncelik ve seviye (L1 en yüksek, L3 en düşük).

### Gömülü yazılım açısından kritik kurallar

| Kural | Konu |
|---|---|
| ARR30-C, ARR38-C, STR31-C | Dizi/tampon sınırları – buffer overflow |
| INT30-C, INT31-C, INT32-C, INT34-C | İşaretsiz sarma, dönüşüm kaybı, işaretli taşma, kaydırma |
| MEM30-C, MEM31-C, MEM34-C | Use-after-free, sızıntı, uygun olmayan free |
| EXP33-C, EXP34-C | Başlatılmamış bellek, NULL işaretçi |
| FIO30-C | Kullanıcı girdisinin format dizgisi olması |
| MSC24-C, STR07-C | Kullanımdan kaldırılmış/güvensiz fonksiyonlar (`gets`, `strcpy`...) |
| MSC30-C, MSC32-C | Güvenlik amaçlı `rand()` |
| CON32-C, CON43-C, SIG31-C | Paylaşılan veriye korumasız erişim, kesme işleyicide paylaşılan nesne |
| ERR33-C | Dönüş değerlerinin kontrolü |

### Otomatik doğrulanabilirlik

Kuralların önemli kısmı statik olarak denetlenebilir (clang-tidy `cert-*` kontrolleri, cppcheck, GCC `-fanalyzer`,
semgrep kuralları). Bazı kurallar (ör. TOCTOU, bazı CON kuralları) yalnızca yaklaşık denetlenebilir; öneriler
(recommendations) çoğunlukla kod incelemesi gerektirir.

### esqa'daki karşılığı

`cert.arr30`, `cert.int30`, `cert.mem30`, `cert.exp33`, `cert.fio30`, `cert.msc24`, `cert.msc30`, `cert.con`,
`cert.err33` (bulgu tabanlı) ve `cert.review` (manuel – karar verilemeyen kurallar için inceleme kontrol listesi).
Her bulgu ilgili CERT kural kimliği ile etiketlenir (`standards: {"CERT C": [...]}`).

---

## 4. CWE – Common Weakness Enumeration

**Yayımlayan:** MITRE Corporation (CISA desteğiyle).
**Sürüm:** CWE 4.x; yıllık **CWE Top 25 Most Dangerous Software Weaknesses** listesi (esqa kataloğu 2024 listesini
temel alır). C diline özgü görünüm: **CWE-658** (Weaknesses in Software Written in C).

### Amaç ve kapsam

Yazılım ve donanım zayıflıkları için ortak bir **sınıflandırma ve sözlük**. Kendisi bir kodlama standardı değildir;
MISRA, CERT ve araç bulgularını ortak bir dilde birleştirmeye, risk önceliklendirmeye ve zafiyet raporlarını (CVE)
kök nedenlerine bağlamaya yarar.

### Gömülü C için en önemli CWE'ler

| CWE | Ad | Top 25 2024 sırası |
|---|---|---|
| CWE-787 | Out-of-bounds Write | 2 |
| CWE-125 | Out-of-bounds Read | 6 |
| CWE-416 | Use After Free | 8 |
| CWE-20 | Improper Input Validation | 12 |
| CWE-119 | Improper Restriction of Operations within the Bounds of a Memory Buffer | 20 |
| CWE-476 | NULL Pointer Dereference | 21 |
| CWE-798 | Use of Hard-coded Credentials | 22 |
| CWE-190 | Integer Overflow or Wraparound | 23 |
| CWE-400 | Uncontrolled Resource Consumption | 24 |
| CWE-362 | Race Condition (Top 25 dışı, gömülü için kritik) | – |
| CWE-121 / 122 | Stack / Heap-based Buffer Overflow | – |
| CWE-134 | Use of Externally-Controlled Format String | – |
| CWE-457 / 908 | Use of Uninitialized Variable / Resource | – |
| CWE-561 | Dead Code | – |
| CWE-674 | Uncontrolled Recursion | – |
| CWE-1104 / 1395 | Unmaintained / vulnerable third-party components | – |

### esqa'daki karşılığı

Her bulgu bir veya daha fazla CWE ile etiketlenir (araçların kendi eşlemesi + esqa'nın tür → CWE eşlemesi).
Güvenlik sayfasındaki CWE dağılımı ve `cwe.top25-memory`, `cwe.top25-int`, `cwe.top25-input`, `cwe.top25-cred`,
`cwe.top25-race`, `cwe.critical` kontrolleri bu etiketleri kullanır. SARIF raporunda CWE'ler kural etiketi olarak
yer alır (GitHub code scanning ve SonarQube içe aktarımı için).

**Sınır:** Bir CWE'nin raporlanmaması o zayıflığın *olmadığını* kanıtlamaz; yalnızca kullanılan araçların o
zayıflığı bu kodda bulamadığını gösterir.

---

## 5. ISO/IEC/IEEE 12207 – Yazılım yaşam döngüsü süreçleri

**Sürüm:** ISO/IEC/IEEE 12207:2017.

### Amaç ve kapsam

Yazılım sistemlerinin edinimi, tedariki, geliştirilmesi, işletimi, bakımı ve elden çıkarılması için **süreç
çerçevesi**. Ürün değil süreç standardıdır; kuruluşlar kendi yaşam döngüsü modellerini bu süreçlere göre
uyarlar (tailoring). AQAP-2210 ve birçok savunma sözleşmesi bu standarda atıf yapar.

### Yapı (30 süreç, 4 grup)

| Grup | Süreçler (madde) |
|---|---|
| Anlaşma (6.1) | Edinim, tedarik |
| Kurumsal proje destek (6.2) | Yaşam döngüsü modeli yönetimi, altyapı, portföy, insan kaynakları, kalite yönetimi, bilgi yönetimi |
| Teknik yönetim (6.3) | 6.3.1 Proje planlama, 6.3.2 izleme ve kontrol, 6.3.3 karar yönetimi, 6.3.4 risk yönetimi, **6.3.5 konfigürasyon yönetimi**, 6.3.6 bilgi yönetimi, **6.3.7 ölçüm**, **6.3.8 kalite güvence** |
| Teknik (6.4) | İş/görev analizi, paydaş ihtiyaçları, gereksinimler, **6.4.4 mimari tanımı**, 6.4.5 tasarım tanımı, sistem analizi, 6.4.7 gerçekleştirme, entegrasyon, **6.4.9 doğrulama**, geçiş, 6.4.11 geçerleme, işletim, bakım, elden çıkarma |

### Otomatik analizin katkısı

Statik analiz platformu doğrudan şu süreçlere **kanıt** üretir:

* **6.4.9 Doğrulama:** Her değişiklikte statik analiz yapılması, sonuçların kaydı.
* **6.3.5 Konfigürasyon yönetimi:** Her analiz bir git revizyonuna (commit, dal) bağlanır; raporlar commit kimliğini taşır.
* **6.3.7 Ölçüm:** Karmaşıklık, tekrar, bellek, bulgu yoğunluğu, eğilim grafikleri.
* **6.3.8 Kalite güvence:** Kalite kapısı (merge engelleme) ile kalite kriterlerinin uygulanması.
* **6.4.4 Mimari tanımı:** Modül bağımlılıkları ve döngüsel bağımlılık tespiti.

Planlama, gereksinim, geçerleme ve organizasyonel süreçler otomatik değerlendirilemez (`12207.plans` – manuel).

---

## 6. ISO/IEC 25010 – Ürün kalite modeli

**Sürüm:** ISO/IEC 25010:2023 (SQuaRE – Systems and software Quality Requirements and Evaluation serisi).

### Amaç ve kapsam

Yazılım ürün kalitesini tanımlamak, belirlemek ve değerlendirmek için **kalite modeli**. 2023 revizyonunda
9 karakteristik vardır:

| Karakteristik | Alt karakteristikler (seçme) | esqa ile ölçülebilir mi? |
|---|---|---|
| İşlevsel uygunluk | Tamlık, doğruluk, uygunluk | Hayır (test) |
| **Performans verimliliği** | Zaman davranışı, **kaynak kullanımı**, **kapasite** | Kısmen: RAM/Flash, stack; zamanlama için WCET/ölçüm gerekir |
| Uyumluluk | Birlikte var olma, birlikte çalışabilirlik | Hayır |
| Etkileşim yeteneği (eski: kullanılabilirlik) | ... | Hayır |
| **Güvenilirlik** | **Hatasızlık** (eski: olgunluk), kullanılabilirlik, hata toleransı, kurtarılabilirlik | Kısmen: hata yoğunluğu |
| **Güvenlik** | Gizlilik, **bütünlük**, inkâr edilemezlik, hesap verebilirlik, özgünlük, direnç | Kısmen: güvenlik bulguları |
| **Bakım yapılabilirlik** | **Modülerlik**, yeniden kullanılabilirlik, **analiz edilebilirlik**, **değiştirilebilirlik**, test edilebilirlik | Evet: karmaşıklık, tekrar, bağımlılık |
| Esneklik (eski: taşınabilirlik) | Uyarlanabilirlik, ölçeklenebilirlik, kurulabilirlik, değiştirilebilirlik | Kısmen |
| Emniyet (safety – yeni) | Operasyonel kısıt, risk tanımlama, güvenli hata, tehlike uyarısı, güvenli entegrasyon | Hayır (sistem analizi) |

### esqa'daki karşılığı

Kalite skorunun bileşenleri bu modele eşlenmiştir: *kalite* ≈ bakım yapılabilirlik + hatasızlık, *güvenlik* ≈ güvenlik,
*bellek* ≈ kaynak kullanımı/kapasite, *mimari* ≈ modülerlik. Kontroller: `25010.analysability` (en yüksek CCN ≤ eşik),
`25010.modifiability` (tekrar ≤ %5), `25010.modularity` (döngüsel bağımlılık yok), `25010.resource` / `25010.resource-flash`
(RAM/Flash ≤ uyarı eşiği), `25010.faultlessness`, `25010.integrity`, `25010.functional` (manuel).

---

## 7. EN 50716 – Demiryolu yazılımı

**Tam adı:** EN 50716:2023 *Railway Applications – Requirements for software development*.
**Önemli:** EN 50716, **EN 50128:2011** (sinyalizasyon/haberleşme yazılımı) ve **EN 50657:2017** (araç üstü yazılım)
standartlarının yerini alır; iki alan tek standartta birleştirilmiştir. Geçiş döneminde projeler sözleşmeye göre
EN 50128 ile de yürütülebilir; Ek A tablolarının yapısı büyük ölçüde korunmuştur.

### Amaç ve kapsam

Emniyetle ilgili demiryolu yazılımının geliştirilmesi, doğrulanması, geçerlenmesi ve bakımı için süreç ve teknik
gereksinimleri tanımlar. Gereksinimlerin sıkılığı **yazılım emniyet bütünlük seviyesine (SIL 0 / Basic Integrity, SIL 1–4)**
göre değişir. Ek A tabloları her teknik için SIL bazında **M** (zorunlu), **HR** (şiddetle önerilir), **R** (önerilir),
**NR** (önerilmez) ve "–" derecelendirmesi verir.

### Statik analizle ilişkili Ek A teknikleri

| Tablo (EN 50128 numaralandırması) | Teknik | esqa karşılığı |
|---|---|---|
| A.4 / A.12 Kodlama standartları | Kodlama standardı (MISRA C), dinamik nesne yok, özyineleme sınırlı, işaretçi kullanımı sınırlı, goto yok | MISRA, `en50716.coding-standard`, `en50716.no-dynamic`, `en50716.no-recursion` |
| A.5 / A.19 Statik analiz | Sınır değer analizi, kontrol akışı, veri akışı, hata tahmini, kod incelemesi | cppcheck, GCC analyzer, clang-tidy (`en50716.static-analysis`) |
| A.18 Performans | Kaynak/bellek kullanımı, yanıt süresi | Bellek ve stack analizi (`en50716.resources`) |
| A.20 / A.23 Bileşenler, modüler yaklaşım | Bileşen boyutu ve karmaşıklığı sınırlı | Karmaşıklık analizi (`en50716.complexity`) |
| §6.7 Destek araçları | Araç sınıflandırması T1/T2/T3, T2 araçlar için doğrulama kanıtı | Manuel (`en50716.tool-qualification`) |

**Araç sınıflandırması:** esqa ve kullandığı statik analiz araçları **T2** sınıfıdır (doğrulama aracı: hatayı
tespit edemeyebilir ama hatayı koda sokamaz). T2 araçlar için araç şartnamesi/kılavuzu ve aracın uygunluğuna dair
kanıt gerekir; esqa'nın [doğruluk raporu](accuracy-report.md) ve `tests/test_accuracy.py` regresyon testi bu
kanıtın bir parçası olarak kullanılabilir, ancak araç doğrulaması projenin bağımsız doğrulayıcısı tarafından onaylanmalıdır.

---

## 8. EN 50126 – Demiryolu RAMS

**Sürüm:** EN 50126-1:2017 (genel RAMS süreci), EN 50126-2:2017 (emniyet için sistem yaklaşımı).

### Amaç ve kapsam

Demiryolu sistemleri için **Güvenilirlik (Reliability), Kullanılabilirlik (Availability), Bakım yapılabilirlik
(Maintainability) ve Emniyet (Safety)** yönetimi. Kavramdan hizmetten çıkarmaya kadar **yaşam döngüsü fazlarını**,
RAMS planını, tehlike kaydını (hazard log), emniyet vakasını (safety case) ve SIL tahsisini tanımlar.
Yazılım geliştirme gereksinimleri EN 50716'ya devredilir.

### Yazılım analizinin katkısı

* **Güvenilirlik:** Çökme/kilitlenmeye yol açabilecek kritik yazılım hataları (taşma, NULL, sonsuz bekleme,
  yarış durumu) – `en50126.reliability`.
* **Emniyet marjları:** RAM/Flash ve görev stack marjları – `en50126.margins`.
* **Tehlike kaydı:** Yazılım kaynaklı tehlikelerin hazard log'a işlenmesi – `en50126.hazard-log` (manuel).

Otomatik analiz RAMS sürecinin yalnızca girdisidir; RAMS hedeflerinin karşılandığını kanıtlamaz.

---

## 9. IEC 61508-3 – Fonksiyonel emniyet, yazılım

**Sürüm:** IEC 61508-3:2010 (Ed. 2). Seri: 61508-1 (genel), -2 (donanım), -3 (yazılım), -4..-7.
Sektörel türevleri: ISO 26262 (otomotiv), EN 50716 (demiryolu), IEC 62304 (medikal), IEC 61511 (proses).

### Amaç ve kapsam

Elektrik/elektronik/programlanabilir elektronik emniyet sistemlerinin yazılımı için yaşam döngüsü gereksinimleri.
Teknikler **Ek A** (SIL 1–4 için HR/R/NR) ve **Ek B** (ayrıntılı tablolar) ile verilir.

### Statik analizle ilişkili tablolar

**Tablo B.1 – Tasarım ve kodlama standartları:**

| Madde | Teknik | esqa kontrolü |
|---|---|---|
| 1 | Kodlama standardı kullanımı | `61508.b1-coding-standard` (MISRA) |
| 2, 3a | Dinamik nesne / değişken yok | `61508.b1-dynamic` |
| 4 | Sınırlı kesme kullanımı | `61508.b1-interrupts` (ISR–görev paylaşımlı veri analizi) |
| 5 | Sınırlı işaretçi kullanımı | `61508.b1-pointers` (işaretçi hataları) |
| 6 | Sınırlı özyineleme | `61508.b1-recursion` (çağrı grafiği) |
| 7 | Yapısal olmayan kontrol akışı yok | MISRA Rule 15.x |
| 8 | Otomatik tip dönüşümü yok | `61508.b1-conversion` (MISRA 10.x, dönüşüm uyarıları) |

**Tablo B.8 – Statik analiz:** kontrol akışı ve veri akışı analizi, sınır değer analizi, çalışma zamanı hata
davranışının statik analizi → `61508.b8-static`; **en kötü durum çalışma süresi (WCET) analizi** → `61508.wcet`
(manuel – esqa CPU zamanlaması için yalnızca yapısal göstergeler (karmaşıklık, döngü/çağrı derinliği, FreeRTOS
görev önceliği) sunar; gerçek WCET ölçüm veya statik WCET aracı gerektirir).

**Tablo B.9 – Modüler yaklaşım:** madde 1 modül boyutu sınırı, 2 karmaşıklık kontrolü, 4 parametre sayısı sınırı →
`61508.b9-modular`.

**Sınır:** Fonksiyonel emniyet değerlendirmesi (FSA), doğrulama planı ve bağımsızlık gereksinimleri tamamen manueldir
(`61508.fsa`).

---

## 10. AQAP-2210 – NATO yazılım kalite güvencesi

**Tam adı:** AQAP-2210 *NATO Supplementary Software Quality Assurance Requirements to AQAP-2110* (Ed. A).
AQAP-2110 (ISO 9001 tabanlı NATO kalite güvence gereksinimleri) ile birlikte sözleşmeye eklenir.

### Amaç ve kapsam

Savunma projelerinde yüklenicinin yazılım kalite güvencesi için **ek gereksinimler**: yazılım geliştirme planı (SDP),
yazılım kalite güvence planı (SQAP), konfigürasyon yönetimi planı (SCMP), doğrulama ve geçerleme kayıtları,
yazılım ürün **metrikleri**, **COTS / yeniden kullanılan yazılımın kontrolü**, problem raporlama ve düzeltici faaliyet,
alt yüklenici yönetimi. ISO/IEC/IEEE 12207 süreçlerine atıf yapar; devlet kalite güvence temsilcisi (GQAR)
kayıtları denetler.

### Otomatik analizin katkısı

| Gereksinim | esqa kanıtı |
|---|---|
| Doğrulama kayıtları | Her analiz commit'e bağlı, raporlar (PDF/HTML/JSON) arşivlenebilir – `aqap.verification-records` |
| Yazılım metrikleri | Karmaşıklık, tekrar, bulgu yoğunluğu, bellek, eğilim – `aqap.metrics` |
| COTS / üçüncü taraf yazılım | SBOM (CycloneDX) ve bilinen zafiyet taraması – `aqap.cots` |
| Problem raporlama ve düzeltici faaliyet | Kritik bulguların durumu, triage geçmişi (kim, ne zaman, gerekçe) – `aqap.problem-reporting` |
| Planlar (SDP, SQAP, SCMP) | Manuel – `aqap.plans` |

---

## 11. IEC 62443-4-1 / 4-2 – Endüstriyel siber güvenlik

**Sürümler:** IEC 62443-4-1:2018 (güvenli ürün geliştirme yaşam döngüsü), IEC 62443-4-2:2019 (IACS bileşenleri için
teknik güvenlik gereksinimleri). Seri, endüstriyel otomasyon ve kontrol sistemleri (IACS) içindir; gömülü
cihazlar 4-2'de **EDR** (Embedded Device Requirements) olarak ele alınır.

### 4-1: Güvenli geliştirme pratikleri (8 pratik)

SM (güvenlik yönetimi), SR (güvenlik gereksinimleri), SD (güvenli tasarım), **SI (güvenli gerçekleştirme)**,
**SVV (güvenlik doğrulama ve geçerleme testleri)**, DM (güvenlik sorunlarının yönetimi), SUM (güvenlik güncellemeleri),
SG (güvenlik kılavuzları). Olgunluk seviyeleri ML1–ML4.

| Gereksinim | İçerik | esqa |
|---|---|---|
| SI-1 | Güvenlik gerçekleştirme incelemesi (statik analiz dahil) | Statik analiz + gizli bilgi taraması (`62443.secrets-scan`) |
| SI-2 | Güvenli kodlama standartları | CERT C / MISRA / CWE bulguları (`62443.si2`) |
| SM-9, SM-10 | Dışarıdan sağlanan bileşenlerin güvenlik gereksinimleri | SBOM (`62443.sbom`), bilinen zafiyetler (`62443.svv3`) |
| SVV-3 | Zafiyet testi (bilinen zafiyet taraması, statik analiz) | Bağımlılık zafiyet analizi |
| SR-2, SVV-4 | Tehdit modeli, penetrasyon testi | Manuel (`62443.threat-model`) |

### 4-2: Bileşen gereksinimleri (seçme)

| Gereksinim | İçerik | esqa |
|---|---|---|
| CR 1.5 | Kimlik doğrulayıcı yönetimi | Sabit kimlik bilgisi/anahtar tespiti (`62443.cr15`) |
| CR 3.5 | Girdi doğrulama | Protokol çerçevesi doğrulama analizi (`62443.cr35`) |
| CR 4.3 | Kriptografi kullanımı | Zayıf rastgele sayı, zayıf algoritma (`62443.cr43`) |
| CR 7.2 | Kaynak yönetimi | Bellek/stack tükenmesi (`62443.cr72`) |
| EDR 3.10, 3.14 | Güncelleme desteği, önyükleme bütünlüğü | Manuel (tasarım incelemesi) |

**Not – AB Siber Dayanıklılık Yasası (CRA):** Avrupa pazarına sunulan dijital ürünler için SBOM ve zafiyet yönetimi
yükümlülükleri getirir (raporlama yükümlülükleri Eylül 2026, ana yükümlülükler Aralık 2027'den itibaren). esqa'nın
CycloneDX SBOM ve zafiyet analizi bu hazırlığa da katkı sağlar.

---

## 12. Analiz tekniği ↔ standart matrisi

| esqa analizi | MISRA | CERT C | CWE | 12207 | 25010 | EN 50716 | EN 50126 | IEC 61508 | AQAP-2210 | IEC 62443 |
|---|---|---|---|---|---|---|---|---|---|---|
| Kodlama kuralları (cppcheck+MISRA, clang-tidy) | ● | ● | ● | ○ | ○ | ● | | ● | ○ | ● |
| Derleyici uyarıları (GCC, ARM GCC) | ● | ● | ● | ○ | | ● | | ● | | |
| Veri/kontrol akışı (GCC analyzer, clang analyzer) | ● | ● | ● | ○ | ● | ● | ● | ● | | ● |
| Güvensiz API, format dizgisi, girdi doğrulama | ● | ● | ● | | ● | | | | | ● |
| Ölü kod / kullanılmayan fonksiyon | ● | | ● | | ● | ● | | ● | | |
| Karmaşıklık, boyut, parametre | | | | ○ | ● | ● | | ● | ○ | |
| Kod tekrarı | | | | | ● | | | | ○ | |
| Çağrı grafiği, modül bağımlılığı, döngüler, özyineleme | ● | | ● | ● | ● | ● | | ● | | |
| Global değişkenler, eşzamanlılık / yarış | ● | ● | ● | | ● | ● | ● | ● | | ● |
| RAM/Flash, stack, FreeRTOS görev stack'i | ● | | ● | ○ | ● | ● | ● | ● | | ● |
| Gizli bilgi taraması (gitleaks, semgrep) | | ● | ● | | ● | | | | | ● |
| SBOM + bilinen zafiyetler | ● (adopted code) | | ● | ○ | | | | | ● | ● |
| Git/commit bazlı analiz, kalite kapısı, eğilim | | | | ● | | ● | | ● | ● | ● |

● doğrudan kanıt · ○ dolaylı / destekleyici kanıt

---

## 13. Otomasyonun sınırları ve önerilen süreç

1. **Araç kapsamı sınırlıdır.** Hiçbir statik analiz aracı tüm hataları bulamaz (bkz. doğruluk raporundaki araç
   katkısı tablosu: hataların bir kısmını yalnızca tek bir araç bulmuştur). esqa birden fazla aracı birleştirerek
   kapsamı artırır ancak "bulgu yok" ≠ "hata yok".
2. **Yanlış pozitifler kaçınılmazdır.** esqa; bilinen kalıplar için kural tabanlı filtreler
   (`rules/false_positives.yaml`), satır içi gerekçeli bastırma, yapılandırma bastırmaları (yazar + son geçerlilik
   tarihi) ve insan triage'ı (*false positive / accepted risk / won't fix*, yorum zorunlu, geçmiş kayıtlı) sunar.
   Bastırılan bulgular raporlarda gerekçesiyle görünmeye devam eder.
3. **Süreç gereksinimleri manueldir.** GEP, sapma onayı, tehdit modeli, WCET, FSA, planlar gibi kontroller
   Standartlar sayfasından **manuel inceleme** olarak (inceleyen, tarih, yorum, kanıt bağlantısı) kaydedilir.
4. **Önerilen kullanım:**
   * Her merge request'te `esqa ci` ile yalnızca **yeni** bulgular üzerinde kalite kapısı (kritik/yüksek = 0).
   * Ana dalda gece analizi ve eğilim takibi; sürüm öncesi PDF raporu ile doğrulama kaydı.
   * Sapma ve triage kararlarının periyodik gözden geçirilmesi (süresi dolan bastırmalar raporda uyarı olarak çıkar).
   * Araç sürümlerinin sabitlenmesi (Docker imajı) ve her araç güncellemesinden sonra doğruluk regresyon testinin
     (`pytest --run-slow`) çalıştırılması – EN 50716 / IEC 61508 araç niteliklendirmesi için kanıt.
