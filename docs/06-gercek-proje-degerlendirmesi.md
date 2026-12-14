# 06 – Gerçek Proje Değerlendirmesi: AWDTMS Uygulama Rehberi ve Açık Kaynak Vaka Çalışması

> **Önemli – kapsam.** Şartname, aracın AWDTMS projesi üzerinde çalıştırılmasını istemektedir. **AWDTMS kaynak kodu bu
> çalışmada paylaşılmadığı için AWDTMS analiz edilmemiştir.** Bu belgede AWDTMS'e ait hiçbir bulgu, skor veya ölçüm
> yoktur. Belge iki kısımdan oluşur:
>
> * **Kısım A** – AWDTMS kaynak koduna erişimi olan ekibin analizi adım adım, tekrarlanabilir biçimde yapması için
>   uygulama rehberi (girdiler, yapılandırma, doğrulama, triage, hedef üzerinde ölçüm, teslimatlar, kontrol listesi).
> * **Kısım B** – Yöntemin gerçek ve büyük bir gömülü projede işlediğini göstermek için halka açık bir FreeRTOS
>   firmware'inin (Bitcraze Crazyflie 2.x) uçtan uca analizi: yapılandırma, sonuçlar, elle doğrulanmış doğru ve yanlış
>   pozitifler, araçların kaçırdığı bir hata ve bu değerlendirme sırasında esqa'da yapılan iyileştirmeler.
>
> Kısım B'deki sayılar Crazyflie'ye aittir; AWDTMS hakkında bir sonuç çıkarmak için kullanılamaz.

## İçindekiler

* [Kısım A – AWDTMS analiz rehberi](#kısım-a--awdtms-analiz-rehberi)
  * [A.1 Girdiler](#a1-girdiler)
  * [A.2 Kurulum ve araç kontrolü](#a2-kurulum-ve-araç-kontrolü)
  * [A.3 Yapılandırma](#a3-yapılandırma)
  * [A.4 Derleme kapsamının doğrulanması](#a4-derleme-kapsamının-doğrulanması)
  * [A.5 İlk (referans) analiz](#a5-ilk-referans-analiz)
  * [A.6 Triage ve yanlış pozitif yönetimi](#a6-triage-ve-yanlış-pozitif-yönetimi)
  * [A.7 Hedef üzerinde doğrulama](#a7-hedef-üzerinde-doğrulama)
  * [A.8 Sürekli analiz (CI/CD)](#a8-sürekli-analiz-cicd)
  * [A.9 Teslimatlar](#a9-teslimatlar)
  * [A.10 Kontrol listesi](#a10-kontrol-listesi)
* [Kısım B – Vaka çalışması: Crazyflie 2.x firmware](#kısım-b--vaka-çalışması-crazyflie-2x-firmware)
  * [B.1 Analiz edilen proje](#b1-analiz-edilen-proje)
  * [B.2 Yapılandırma ve kısıtlar](#b2-yapılandırma-ve-kısıtlar)
  * [B.3 Araç durumu](#b3-araç-durumu)
  * [B.4 Genel sonuç](#b4-genel-sonuç)
  * [B.5 Güvenlik ve bağımlılıklar](#b5-güvenlik-ve-bağımlılıklar)
  * [B.6 Bellek, stack ve FreeRTOS](#b6-bellek-stack-ve-freertos)
  * [B.7 Kod kalitesi](#b7-kod-kalitesi)
  * [B.8 Mimari](#b8-mimari)
  * [B.9 Eşzamanlılık](#b9-eşzamanlılık)
  * [B.10 Elle doğrulanmış bulgular](#b10-elle-doğrulanmış-bulgular)
  * [B.11 Araçların bulamadığı bir hata](#b11-araçların-bulamadığı-bir-hata)
  * [B.12 Değerlendirmenin esqa'ya katkısı](#b12-değerlendirmenin-esqaya-katkısı)
  * [B.13 Sınırlamalar](#b13-sınırlamalar)
  * [B.14 Sonuç](#b14-sonuç)
* [Kısım C – Vaka çalışması: Klipper MCU firmware](#kısım-c--vaka-çalışması-klipper-mcu-firmware)
  * [C.1 Proje ve seçilme nedeni](#c1-proje-ve-seçilme-nedeni)
  * [C.2 İlk deneme ve bulunan sorunlar](#c2-ilk-deneme-ve-bulunan-sorunlar)
  * [C.3 Sıfır yapılandırma](#c3-sıfır-yapılandırma)
  * [C.4 Yapılandırılmış analiz (STM32F407)](#c4-yapılandırılmış-analiz-stm32f407)
  * [C.5 Sınırlamalar](#c5-sınırlamalar)

---

## Kısım A – AWDTMS analiz rehberi

Bu kısım, AWDTMS kaynak koduna erişimi olan bir mühendisin analizi **tek oturumda başlatıp, birkaç iterasyonda
denetlenebilir bir sonuca** götürmesi için yazılmıştır. Adımlar Kısım B'deki gerçek proje deneyimine dayanır; her
adımda "neden" ve "nasıl doğrulanır" belirtilmiştir.

### A.1 Girdiler

Analize başlamadan önce aşağıdakiler toplanmalıdır. Eksik her girdi, raporda hangi analizin eksik kalacağını belirler.

| Girdi | Neden gerekli | Yoksa ne olur |
|---|---|---|
| Kaynak kod (git deposu, analiz edilecek commit/etiket) | Bulguların commit'e bağlanması, baseline karşılaştırması, git geçmişinde gizli bilgi taraması | Git dışı dizin de analiz edilir; ancak yeni/düzeltilen bulgu ayrımı ve geçmiş taraması yapılamaz |
| Derleme sistemi (Makefile / CMake / IDE projesi) ve **çalışan bir derleme komutu** | ELF, map, `.su`/`.ci` dosyaları ve `compile_commands.json` buradan üretilir | RAM/Flash raporu çıkmaz; stack analizi esqa'nın kendi derlemesiyle sınırlı kalır |
| Çapraz derleyici ve sürümü (ör. `arm-none-eabi-gcc 13.2`) | Analiz derleyicinin gördüğü bayraklarla yapılmalıdır; SBOM'a girer | Hedef bayrakları (`-mcpu`, FPU, ABI) varsayılanlarla tahmin edilir |
| Linker betiği, ELF ve map dosyası | Bellek bölgeleri, bölüm boyutları, en büyük semboller | RAM/Flash doluluğu ve sınır kontrolü yapılmaz |
| `FreeRTOSConfig.h` (veya kullanılan RTOS yapılandırması) | Heap şeması, `configTOTAL_HEAP_SIZE`, stack taşma denetimi, statik ayırma | Görev/heap bütçesi değerlendirmesi eksik kalır |
| Üçüncü taraf bileşen listesi (HAL, CMSIS, RTOS, TCP/IP, dosya sistemi, kripto) ve sürümleri | SBOM ve bilinen zafiyet (CVE) eşleştirmesi; bulguların "üçüncü taraf" ayrımı | esqa sürümü başlıklardan çıkarmaya çalışır; bulunamayan sürüm "bilinmiyor" görünür |
| Derleme sırasında **üretilen** başlıklar (Kconfig `autoconf.h`, `sdkconfig.h`, `version.h`) | Bu başlıklar olmadan pek çok dosya derlenemez | Derlenemeyen dosyalar clang/gcc tabanlı analizlerden düşer (raporda sayısı yazılır) |
| Hedeflenen standartlar ve güvenlik bütünlük seviyesi (ör. EN 50716 SIL, IEC 61508 SIL, IEC 62443 SL) | Hangi standart kontrollerinin uygulanacağı ve kalite kapısı eşikleri | Varsayılan standart seti kullanılır |
| MISRA uyum planı: kural yeniden kategorilendirme planı (GRP), sapma (deviation) kayıtları | MISRA Compliance:2020'ye göre uyum beyanı | Tüm MISRA kuralları orijinal kategorisiyle değerlendirilir |
| Hedeften ölçümler (isteğe bağlı): `vTaskList` / `vTaskGetRunTimeStats` çıktısı | Görev başına CPU yükü ve gerçek stack kullanımı | Yalnız statik tahmin raporlanır |

### A.2 Kurulum ve araç kontrolü

Kurulum için [02 – Kurulum](02-kurulum.md) belgesine bakın (Docker imajı tüm araçları içerir). Ardından:

```bash
esqa doctor
```

Bu komut her analiz aracının bulunup bulunmadığını ve sürümünü gösterir. Analiz raporunun "Araçlar" tablosunda da
aynı bilgi yer alır. **Bir aracın eksik olması analizi durdurmaz, ancak o aracın kapsadığı kontroller raporda
"çalışmadı" olarak görünür.** Resmî bir değerlendirmede tüm araçlar kurulu olmalıdır.

### A.3 Yapılandırma

```bash
esqa init <awdtms-dizini>
```

`esqa init` dizin yapısını, derleme sistemini, `FreeRTOSConfig.h` dosyasını ve bilinen üçüncü taraf dizinlerini
algılayıp bir `esqa.yml` üretir. Bu dosya **mutlaka gözden geçirilmelidir**. Aşağıdaki iskelet, AWDTMS için
doldurulacak alanları gösterir (`<...>` ile gösterilen değerler projeye özgüdür):

```yaml
name: awdtms
version: <sürüm veya etiket>
target:
  mcu: <MCU parça numarası>          # ör. STM32F767ZI
  cpu: <çekirdek>                    # ör. cortex-m7; hedef bayrakları buradan türetilir
  toolchain: arm-none-eabi

sources:
  include: ["<uygulama kaynak dizinleri>/**"]
  exclude: ["<test ve araç dizinleri>/**"]
  third_party:                       # projenin bakımını yapmadığı her kod
    - "<HAL/CMSIS dizini>/**"
    - "<RTOS dizini>/**"
    - "<ara katman: TCP/IP, dosya sistemi, USB, kripto>/**"
    - "<uygulama dizini içinde kopyalanmış satıcı sürücüleri>"
  generated_headers: {}              # derleme üretimi başlıklar yalnız derleme yapılamıyorsa (bkz. A.4)

build:
  command: <tam derleme komutu>      # ör. make -j8 all
  compile_commands: build/compile_commands.json
  elf: build/<firmware>.elf
  map: build/<firmware>.map
  stack_usage_dir: build             # -fstack-usage -fcallgraph-info=su çıktıları

memory:
  freertos_config: <yol>/FreeRTOSConfig.h
  runtime_stats: <isteğe bağlı: hedeften alınan vTaskList / run-time stats dosyası>

standards: [MISRA-C:2012, CERT-C, CWE, EN-50716, IEC-61508, IEC-62443]   # projenin güvenlik planına göre

misra:
  recategorization: {}               # projenin onaylı GRP'si (yalnız MISRA Compliance:2020'nin izin verdiği değişiklikler)

quality_gate:
  only_new: true                     # mevcut teknik borç değil, yeni eklenen bulgular engellenir
  max_new: { critical: 0, high: 0 }
  block_on_secrets: true
```

Alanların ayrıntısı [03 – Kullanım kılavuzu §3](03-kullanim-kilavuzu.md#3-proje-yapılandırması-esqayml)'tedir. Gerçek
proje deneyiminden çıkan dikkat noktaları:

1. **`third_party` eksiksiz olmalıdır.** Uygulama dizininin içine kopyalanmış satıcı sürücüleri (sensör API'leri,
   I²C aygıt sınıfları) de üçüncü taraftır. Bu kodların bulguları silinmez; "üçüncü taraf" olarak ayrı gösterilir,
   skora ve kalite kapısına girmez. Ayrım yapılmazsa skor, projenin kendi kodunu değil satıcı kodunu ölçer.
2. **ABI ve anlam değiştiren derleyici bayrakları gerçek derlemeyle aynı olmalıdır**: `-funsigned-char`,
   `-fshort-enums`, `-mfp16-format=ieee`, `-mfloat-abi`, `-std=`. Örneğin `-mfp16-format` olmadan `__fp16` kullanan
   dosyalar derlenemez; `-funsigned-char` farkı işaret dönüşümü uyarılarını değiştirir. esqa bu bayrakları tüm
   araçlara aktarır (clang'ın desteklemediği gcc'ye özgü olanlar hariç).
3. **Derleme ile üretilen başlıklar**: derleme yapılabiliyorsa `compile_commands.json` yeterlidir. Yapılamıyorsa
   (ör. analiz ortamında derleyici araç zinciri yoksa) `sources.generated_headers` ile verilir; bunun bir yaklaşıklık
   olduğu raporda belirtilmelidir.
4. **Statik bellek ayırma**: `configSUPPORT_STATIC_ALLOCATION` ve `xTaskCreateStatic` kullanılıyorsa heap bütçesi
   bu görevleri saymaz; görev oluşturma bir proje makrosuyla sarılmışsa esqa makroyu genişletir. Görev tablosunda
   stack boyutu "?" görünen görev kalmamalıdır.

### A.4 Derleme kapsamının doğrulanması

Analiz sonuçlarının güvenilirliği, araçların kaynak kodu derleyicinin gördüğü gibi görmesine bağlıdır. İlk analizden
sonra raporun **Araçlar** tablosundaki notlar kontrol edilir:

| Not | Anlamı | Yapılacak |
|---|---|---|
| `clang-tidy reported N compile error(s)` | N dosyada derleme hatası; bu dosyalarda clang tabanlı analiz eksik | Eksik include dizini / define / üretilen başlık tamamlanır; hedef: 0 |
| `N translation unit(s) failed to compile for stack analysis` | Stack analizi bu dosyalardaki fonksiyonları göremez | Gerçek derlemenin `.su`/`.ci` çıktıları `build.stack_usage_dir` ile verilir |
| `semgrep N dosyayı ayrıştıramadı` | Listelenen dosyalarda semgrep güvenlik kuralları çalışmadı | Dosyalar elle incelenir veya diğer araçların kapsamı not edilir |
| `ELF/map dosyası bulunamadı` | RAM/Flash raporu yok | `build.elf` / `build.map` verilir |
| Görev tablosunda "?" stack boyutu veya "bilinmiyor" durumu | Görevin stack boyutu veya giriş fonksiyonunun çağrı ağacı çözülemedi | İlgili makro/başlık eksikliği giderilir; çözülemezse elle hesaplanır |

**Kabul ölçütü:** derleme hatası sayısı sıfır (veya kalan her hata gerekçelendirilmiş), tüm görevlerin stack boyutu
çözülmüş, SBOM'da beklenen tüm bileşenler sürümleriyle listelenmiş olmalıdır. Bu ölçüt sağlanmadan bulgu sayıları ve
skor yorumlanmamalıdır.

### A.5 İlk (referans) analiz

```bash
esqa analyze <awdtms-dizini> -f all -o reports/baseline --baseline none
```

Bu analiz, sonraki tüm karşılaştırmaların referansıdır (`--baseline none`: önceki analizle kıyaslama yapılmaz).
`-f all` HTML, PDF, JSON, SARIF, CycloneDX SBOM, JUnit, GitLab Code Quality, CSV ve Markdown raporlarını üretir.
Sonuç veritabanına kaydedilir ve web arayüzünde (`esqa serve`) incelenebilir.

### A.6 Triage ve yanlış pozitif yönetimi

Statik analiz bulgularının bir kısmı yanlış pozitiftir; bir kısmı doğru ama kabul edilebilir risktir. Her bulgu
**kaynak kod okunarak** sınıflandırılır. Önerilen inceleme sırası:

| Sıra | Bulgu grubu | Doğrulama yöntemi | Sık görülen yanlış pozitif kalıbı |
|---|---|---|---|
| 1 | Kritik/yüksek güvenlik (CVE, taşma, NULL, başlatılmamış değişken, sabit gizli bilgi) | Veri akışını kaynağından izleyin; CVE için etkilenen modülün gerçekten derlendiğini kontrol edin | Yol duyarsızlık (gerçekte birlikte gerçekleşemeyen koşullar), en az bir kez dönen döngüler |
| 2 | Bellek: görev stack taşması / düşük marj, heap bütçesi | En kötü çağrı yolunu (raporda listelenir) okuyun; yol gerçekten bu görevde alınabilir mi? | Yalnız başka bir yapılandırmada alınan dal; hata işleyici yolları |
| 3 | Eşzamanlılık: görev↔görev ve ISR↔görev veri yarışları | Değişkene erişen görevleri ve koruma mekanizmasını (mutex, kritik bölge, atomik tip) kontrol edin | Yalnız başlatma sırasında yazılan değişkenler (esqa bunları ayrı gösterir) |
| 4 | Mimari: döngüsel bağımlılık, katman ihlali | Bağımlılığın bilinçli olup olmadığına karar verin | Başlık dosyası çiftleri arasında yalnız tip paylaşımı |
| 5 | Kodlama standardı (MISRA, CERT) | Kural kapsamını GRP ile belirleyin; kalan ihlaller ya düzeltilir ya sapma kaydıyla kabul edilir | Donanım yazmaç erişimi (Rule 11.4), satıcı makroları |
| 6 | Karmaşıklık, kod tekrarı, ölü kod | Yeniden düzenleme planına alın | Tablo/başlatıcı tekrarları (veri klonları ayrı raporlanır) |

Karar kayıt yolları ([03 – §8](03-kullanim-kilavuzu.md#8-bulgu-yönetimi)):

* **Triage** (arayüz veya `esqa triage`): *yanlış pozitif*, *kabul edilen risk*, *düzeltilmeyecek* durumları gerekçe
  ister; karar bulgunun parmak izine bağlıdır ve kod kaysa da geçerli kalır. Her değişiklik denetim izine yazılır.
* **`esqa.yml` → `suppressions`**: kural + yol (+ satır), **gerekçe, yazar ve son geçerlilik tarihi** zorunlu tutulmalıdır.
  Tarihi geçen bastırma uygulanmaz ve raporda uyarı olarak görünür. Kısım B'de iki örnek vardır.
* **Satır içi** `esqa-suppress(...)` / `esqa-deviation(Rule x.y)`: kodla birlikte gözden geçirilen kararlar için.
* **MISRA GRP**: projenin uygulamadığı Advisory kurallar *Disapplied* yapılır; bulgular silinmez, gerekçeyle saklanır.

Yanlış pozitif kararı verilen bulgu, mümkünse hedef üzerinde ölçümle (A.7) teyit edilmeli ve bastırmanın son
geçerlilik tarihi bu doğrulamaya göre belirlenmelidir.

### A.7 Hedef üzerinde doğrulama

Statik analiz, çalışma zamanı davranışını tahmin eder; aşağıdaki değerler **hedef donanımda ölçülerek** teyit
edilmelidir. Ölçümler en kötü durum senaryolarında (tüm haberleşme kanalları aktif, en yoğun veri akışı, hata
senaryoları) yapılmalıdır.

| Ölçüm | Nasıl | esqa'daki karşılığı |
|---|---|---|
| Görev stack kullanımı | Her görev için `uxTaskGetStackHighWaterMark()` (kelime cinsinden kalan en düşük stack); geliştirme derlemesinde `configCHECK_FOR_STACK_OVERFLOW = 2` | Bellek → görev tablosu (tahmini ihtiyaç ve marj) |
| Heap | `xPortGetMinimumEverFreeHeapSize()`; `configUSE_MALLOC_FAILED_HOOK = 1` | `esqa:rtos.heap-budget` tahmini |
| CPU yükü | `configGENERATE_RUN_TIME_STATS = 1` ve `vTaskGetRunTimeStats()` çıktısı `memory.runtime_stats` ile verilir | Bellek → görev başına CPU yükü |
| Kesme gecikmesi / WCET | DWT döngü sayacı (Cortex-M3/4/7) veya GPIO + osiloskop ile kritik fonksiyonların süresi | Statik analiz WCET hesaplamaz; karmaşıklık ve çağrı derinliği yalnız aday listesidir |
| Ana yığın (MSP) | Başlangıçta stack bölgesini bir desenle doldurup çalışma sonrası okuma | Stack → ISR ve iç içe kesme üst sınırı |

### A.8 Sürekli analiz (CI/CD)

Referans analiz ve triage tamamlandıktan sonra analiz her birleştirme isteğinde çalıştırılır:

```bash
esqa ci <awdtms-dizini> -o esqa-reports
```

`quality_gate.only_new: true` ile kapı yalnız **yeni** bulgulara bakar: mevcut teknik borç birleştirmeyi engellemez,
ancak yeni kritik/yüksek bulgu, yeni sabit gizli bilgi veya eşik aşımı engeller. Sağlayıcıya özgü şablonlar ve
birleştirme engelleme ayarı için [05 – CI/CD entegrasyonu](05-ci-cd-entegrasyonu.md).

### A.9 Teslimatlar

| Teslimat | Kaynak |
|---|---|
| Analiz raporu (HTML ve PDF) | `esqa analyze -f html,pdf` |
| Makine okunur sonuçlar (JSON, SARIF) | `-f json,sarif` (SARIF, GitHub/GitLab kod tarama ve IDE'lerde açılır) |
| Yazılım malzeme listesi (CycloneDX SBOM) ve bilinen zafiyetler | `-f cyclonedx`; rapordaki Güvenlik bölümü |
| Triage kayıtları (gerekçe, karar veren, tarih) | Web arayüzü → bulgu geçmişi; raporlarda gerekçeyle |
| MISRA uyum matrisi + GRP + sapma kayıtları | Standartlar sayfası; HTML/PDF rapor |
| Hedef ölçüm sonuçları (A.7) | Test raporu; `memory.runtime_stats` |
| Manuel inceleme listesi | Standartlar sayfasındaki "manuel" maddeler (süreç, dokümantasyon, gereksinim izlenebilirliği) |

### A.10 Kontrol listesi

* [ ] Analiz edilen commit/etiket ve araç sürümleri kayıt altında (raporun başlığında ve "Araçlar" tablosunda)
* [ ] `esqa doctor`: tüm araçlar kurulu
* [ ] `third_party` listesi satıcı kodunun tamamını kapsıyor; SBOM beklenen bileşenleri sürümleriyle içeriyor
* [ ] Derleme hatası sayısı 0 veya her kalan hata gerekçeli; semgrep'in ayrıştıramadığı dosyalar not edildi
* [ ] Tüm görevlerin stack boyutu çözümlenmiş; "taşma" ve "düşük marj" görevlerin çağrı yolu incelendi
* [ ] Tüm kritik ve yüksek bulgular kaynak kod okunarak sınıflandırıldı (düzelt / yanlış pozitif / kabul edilen risk)
* [ ] Her bastırmanın gerekçesi, yazarı ve son geçerlilik tarihi var
* [ ] MISRA GRP ve sapma kayıtları proje kalite planıyla uyumlu
* [ ] Hedef üzerinde stack, heap ve CPU ölçümleri yapıldı; statik tahminlerle karşılaştırıldı
* [ ] CI kalite kapısı yeni bulgular için etkin
* [ ] Raporda, otomatik sonuçların standart uygunluğunu tek başına kanıtlamadığı açıkça belirtildi

---

## Kısım B – Vaka çalışması: Crazyflie 2.x firmware

### B.1 Analiz edilen proje

| Özellik | Değer |
|---|---|
| Proje | Bitcraze Crazyflie 2.x firmware (`github.com/bitcraze/crazyflie-firmware`), GPL-3.0 |
| Sürüm | `master`, commit `2231bbf` (2026-12-02), `git describe`: `2026.08-107-g2231bbf` |
| Platform | CF2: STM32F405RG, Cortex-M4F (FPU), 1 MB Flash / 192 KB RAM |
| RTOS | FreeRTOS 10.4.1, port `GCC/ARM_CM4F`, `heap_4`, `configTOTAL_HEAP_SIZE` = 30000, statik ayırma açık |
| Boyut | 482 birinci taraf dosya, 56,6 KLOC (yorum/boş satır hariç), 2672 fonksiyon, 50 FreeRTOS görevi |
| Haberleşme | CRTP radyo protokolü (nRF51 üzerinden), UART, I²C, SPI, USB; 20'den fazla genişletme kartı (deck) sürücüsü |

Bu proje, kod tabanının büyüklüğü, FreeRTOS kullanımı, kesme ağırlıklı sürücüleri, çok sayıda haberleşme protokolü ve
projenin içine kopyalanmış satıcı kütüphaneleri nedeniyle seçildi. Projenin MISRA C veya bir fonksiyonel güvenlik
standardına uygunluk iddiası **yoktur**; aşağıdaki MISRA ve standart sonuçları bu bağlamda okunmalıdır.

### B.2 Yapılandırma ve kısıtlar

Kullanılan yapılandırma depoda [`examples/crazyflie/esqa.yml`](../examples/crazyflie/esqa.yml) olarak yer alır.
Analiz şu komutla yapılmıştır (Crazyflie deposunun değiştirilmemiş bir kopyası üzerinde):

```bash
esqa analyze crazyflie-firmware -c examples/crazyflie/esqa.yml --no-build -f all -o reports
```

**İlk değerlendirmede derleme yapılmadı.** Analiz ortamının politikası, indirilen projenin kendi derleme
betiklerinin (Kconfig + make) çalıştırılmasına izin vermedi; bu nedenle `--no-build` kullanıldı. Derleme onayı
sonradan alındı; derlemeli sonuçlar B.12'nin sonundaki "Derlemeli analiz" bölümündedir. Derlemesiz analizin
sonuçları:

* ELF ve map dosyası yok: **RAM/Flash doluluğu raporlanmadı.**
* Stack analizi, esqa'nın her çeviri birimini `-fstack-usage -fcallgraph-info=su` ile kendisinin derlemesine dayanır.
  343 birimin 18'i derlenemedi; bunların çoğu CF2 derlemesine zaten girmeyen dosyalardır (CF1 sürücüleri
  `nrf24l01.c` / `hmc5883l.c`, STM32F1 kalıntısı `system_stm32f10x.c`, USB host modu, yalnız F42x'te bulunan FMC
  sürücüsü), kalanlar Kconfig yaklaşıklığında eksik kalan seçeneklere bağlıdır (`servo.c`, `lhtesterdeck.c`,
  `controller.c`, `health.c` vb.).
* Kconfig'in ürettiği `autoconf.h`, Kconfig dosyalarındaki `default` değerleri ve `configs/cf2_defconfig` metin
  olarak işlenerek **yaklaşık** üretildi ([`examples/crazyflie/kconfig_defaults.py`](../examples/crazyflie/kconfig_defaults.py);
  yalnız metin işler, projeden hiçbir şey çalıştırmaz) ve `sources.generated_headers` ile verildi. Gerçek
  derlemede bazı seçenekler farklı olabilir.
* Derleyici bayrakları gerçek derlemeyle aynı tutuldu (`-mcpu=cortex-m4 -mthumb -mfloat-abi=hard
  -mfpu=fpv4-sp-d16 -mfp16-format=ieee -std=gnu11`); `-mfp16-format=ieee` olmadan `__fp16` kullanan dosyalar
  derlenemez.

**Üçüncü taraf ayrımı:** `vendor/**` (FreeRTOS, CMSIS, libdw1000), `src/lib/**` (ST Standard Peripheral Library,
USB kütüphaneleri, FatFs, VL53L1 API) ve `src/` içine kopyalanmış satıcı sürücüleri (Bosch sensör API'leri,
I2Cdev tabanlı MPU6050/MPU6500/HMC5883L/AK8963 sınıfları) üçüncü taraf olarak işaretlendi. Bu kodun 249 bulgusu
raporda ayrı gösterilir, skora ve kalite kapısına girmez.

**FreeRTOS port seçimi:** Crazyflie, FreeRTOS çekirdeğini tüm portlarıyla (GCC, IAR, Keil, ARM_CM0 … ARM_CM33, MPU
varyantları) ve beş heap uygulamasıyla birlikte taşır. esqa kullanılan portu include yolundan (`GCC/ARM_CM4F`),
heap'i `vendor/Kbuild` dosyasındaki `heap_4.o` satırından belirledi ve kullanılmayan 411 port/heap dosyasını analiz
dışı bıraktı.

### B.3 Araç durumu

| Araç | Sürüm | Süre | Bulgu | Not |
|---|---|---|---|---|
| clang-tidy / Clang Static Analyzer | 18.1.3 | 23 s | 808 | 83 derleme hatası (yaklaşık `autoconf.h`, CF1/F1 dosyaları) – bu dosyalarda sonuçlar eksik |
| gcc (uyarılar + `-fanalyzer`) | 13.2 | 8 s | 3921 | |
| cppcheck + MISRA eklentisi | 2.13.0 | 6 s | 3536 | MISRA eklentisi bazı makro dizilerinin boyutunu çözemedi (yapılandırma uyarısı) |
| semgrep (esqa gömülü kural paketi) | 1.188.0 | 15 s | 5 | 4 dosya ayrıştırılamadı (`locodeck.c`, `extrx.c`, `lighthouse_core.c`, `serial_4way.c`), 41 dosya kısmen |
| gitleaks | 8.21.2 | 25 s | 0 | 25 genel eşleşme C tanımlayıcısı olduğu için elendi (bkz. B.10) |
| Mimari (libclang çağrı/include grafiği) | – | 46 s | 617 | |
| Stack (`-fstack-usage`, çağrı grafiği) | gcc 13.2 | 11 s | 6 | 18 çeviri birimi derlenemedi |
| FreeRTOS | – | <1 s | 17 | port `GCC/ARM_CM4F`, `heap_4`; 411 kullanılmayan dosya analiz dışı |
| Eşzamanlılık | – | <1 s | 100 | |
| Karmaşıklık (lizard), kod tekrarı | – | 3 s | 303 | |
| SBOM + bilinen zafiyetler | – | 5 s | 5 | çevrim dışı zafiyet listesi |
| Bellek (ELF/map) | – | – | 0 | ELF yok (derleme yapılmadı) |

Toplam süre: 75–85 s (4 çekirdekli analiz makinesi, cppcheck önbelleği sıcak; ölçümler makinenin o andaki yüküne göre değişti).

### B.4 Genel sonuç

| Ölçüt | Değer |
|---|---|
| Kalite skoru | **45,7 (E)** – kalite 0,0 · güvenlik 44,2 · mimari 98,7 · bellek 79,6 · uyumluluk 38,1 |
| Aktif bulgu (birinci taraf) | 21 913: kritik 7 · yüksek 112 · orta 8477 · düşük 12 524 · bilgi 793 |
| Üçüncü taraf bulgusu (skora girmez) | 14 653 |
| Gerekçeli bastırma | 9 bulgu (son geçerlilik 2027-06-30) |
| Kategori dağılımı | kalite 21 409 · mimari 285 · güvenlik 194 · bellek 25 |

Değerler, cppcheck'in derleyici makrolarıyla çalıştığı sürümle alınmıştır (B.12, "cppcheck kapsamı"). İlk
analizde cppcheck birimlerin %80'ini denetleyemiyordu; o analizde aktif bulgu 8654, kritik 3, yüksek 121, kalite
skoru 49,1 idi. Bellek alt skoru, checkout'taki derleme çıktısından okunan RAM doluluğunu (%80,8, uyarı eşiği %80)
içerir.

**Kalite skorunun sıfır olmasının nedeni.** Kalite kategorisinin ceza yoğunluğu 408,2 / KLOC'tur
(23 121 ceza puanı / 56,65 KLOC). Bunun büyük kısmı MISRA C:2012 ihlalleridir (cppcheck MISRA eklentisinin 14 474
bulgusu) ve derleyici uyarılarıdır (3450). Crazyflie MISRA'yı hedeflemez; bu nedenle skor, projenin hedeflemediği bir
kodlama standardına göre düşüktür. Gerçek bir değerlendirmede iki yol vardır: projenin onaylı bir GRP'si ile Advisory
kuralların *Disapplied* yapılması ya da MISRA'yı hiç hedeflemeyen projede `analyzers.misra: false`. Skor bir
karşılaştırma aracıdır; tek başına "iyi/kötü yazılım" kararı değildir. Asıl değer, aşağıdaki doğrulanmış bulgulardadır.

### B.5 Güvenlik ve bağımlılıklar

**Bilinen zafiyetler (FreeRTOS 10.4.1):**

| CVE | CVSS | Konu | Bu yapılandırmada |
|---|---|---|---|
| CVE-2021-31571 | 9,8 | `xQueueGenericCreate` boyut hesabında tamsayı taşması | **uygulanabilir** (kritik) |
| CVE-2021-31572 | 9,8 | `stream_buffer.c` büyük boyutla oluşturmada tamsayı taşması | **uygulanabilir** (kritik) |
| CVE-2021-32020 | 9,8 | heap yönetiminde (`pvPortMalloc`) yetersiz sınır denetimi | **uygulanabilir** (kritik; `heap_4` kullanılıyor) |
| CVE-2021-43997 | 7,8 | MPU / ARMv8-M portlarında yetki yükseltme | uygulanamaz (port `GCC/ARM_CM4F`) – bilgi |
| CVE-2024-28115 | 7,8 | ARMv7-M MPU portlarında yetki yükseltme | uygulanamaz (port `GCC/ARM_CM4F`) – bilgi |

İlk üç zafiyet, saldırganın kuyruk/akış tamponu/heap boyutunu kontrol edebildiği durumlarda istismar edilebilir;
Crazyflie'de bu boyutlar derleme zamanı sabitleridir, dolayısıyla pratik risk düşüktür. Yine de çekirdeğin
düzeltilmiş bir sürüme (≥ 10.4.3, MPU düzeltmeleri için ≥ 10.6.2) yükseltilmesi önerilir; yükseltme yapılmayacaksa
bulgu gerekçesiyle *kabul edilen risk* olarak işaretlenmelidir.

**SBOM (CycloneDX 1.5, [`examples/crazyflie/results/crazyflie-2231bbf.cdx.json`](../examples/crazyflie/results/crazyflie-2231bbf.cdx.json)):**

| Bileşen | Sürüm | Lisans | Konum |
|---|---|---|---|
| FreeRTOS-Kernel | 10.4.1 (port `GCC/ARM_CM4F`, `heap_4`) | MIT | `vendor/FreeRTOS` |
| CMSIS-Core | 5.4 | Apache-2.0 | `vendor/CMSIS` |
| libdw1000 | 1.0 | Apache-2.0 | `vendor/libdw1000` |
| STM32F4xx Standard Peripheral Library | 1.8.0 | ST MCD-ST Liberty SW License v2 | `src/lib/STM32F4xx_StdPeriph_Driver` |
| STM32 USB Device Library | 1.2.1 | ST SLA0044 | `src/lib/STM32_USB_Device_Library` |
| STM32 USB OTG Driver | 2.2.1 | ST SLA0044 | `src/lib/STM32_USB_OTG_Driver` |
| ST VL53L1 Time-of-Flight API | 2.2.1 | BSD-3-Clause veya ST özel lisans | `src/lib/vl53l1` |
| FatFs | R0.14a | FatFs lisansı (BSD tarzı) | `src/lib/FatFS` |
| STM32F10x Standard Peripheral Library | 3.1.2 | belirlenemedi | `src/lib/CMSIS/Core/CM3` (CF2'de kullanılmayan kalıntı) |
| arm-none-eabi-gcc | 13.2 | GPL-3.0-or-later WITH GCC-exception-3.1 | araç zinciri |

Lisans uyumluluğu (GPL-3.0 ürün + ST SLA0044 lisanslı USB kütüphaneleri) bir hukuki değerlendirme konusudur; esqa
yalnızca envanteri ve lisans kimliklerini çıkarır.

**Kaynak koddaki güvenlik bulguları (seçme):**

* `strcpy` / `strcat` (8 yüksek): çoğu sabit dizgiyi yeterli boyuttaki bir tampona kopyalar (`info.c:94`,
  `crtpservice.c:89`, `DTR_handlers.c:73-77`) – doğru bulgu, düşük risk. `param_logic.c:694-697` ise
  `"prm/" + grup + "." + ad` anahtarını `KEY_LEN 30  // FIXME` boyutlu tampona `strcat` ile birleştirir; sınır yalnız
  CRTP TOC paket boyutunun örtük kısıtına dayanır, kodda denetlenmez. `snprintf` ve derleme zamanı uzunluk denetimi
  önerilir.
* `semgrep: esqa-protocol-tainted-index` (5 yüksek, `bccam_uart_link.c`): yanlış pozitif (bkz. B.10).

### B.6 Bellek, stack ve FreeRTOS

| Ölçüt | Değer |
|---|---|
| Fonksiyon (stack verisi olan) | 3882 |
| En büyük tek çerçeve / en kötü çağrı zinciri | 1216 B / 1632 B (birinci taraf) |
| `main` en kötü durumu | 368 B |
| Tek ISR en kötü durumu | 280 B (`MemManage/BusFault/UsageFault_Handler` → hata kaydı) |
| İç içe kesme kaba üst sınırı | 2176 B (38 işleyicinin toplamı; öncelik seviyeleri bilinmediği için elle daraltılmalı) |
| FreeRTOS heap tahmini | 27200 B / 30000 B – heap'ten oluşturulan 26 görevin stack + TCB toplamı |

Heap tahmini bir **üst sınırdır**: kart (deck) sürücülerinin görevleri yalnız ilgili kart takılıysa oluşturulur;
statik oluşturulan 24 görev (`xTaskCreateStatic`) heap'ten düşülmez. Kesin değer hedefte
`xPortGetMinimumEverFreeHeapSize()` ile ölçülmelidir.

**Görev stack durumu (50 görev):** yeterli 40 · düşük marj 3 · sınırsız (özyineleme) 5 · bilinmiyor 1 · taşma 1.

| Görev | Ayrılan | Tahmini ihtiyaç | Durum | Değerlendirme |
|---|---|---|---|---|
| `pmTask` (PWRMGNT) | 600 B (statik) | 656 B | taşma → **bastırıldı** | Yanlış pozitif (B.10): en kötü yol yalnız `LED_BLUE_NRF` için alınan bir daldan geçer |
| `lesdeqCmdTask`, `crtpSrvTask`, `platformSrvTask` | 600 B | 544–576 B | düşük marj | Marj < %20; hedefte high-water-mark ile doğrulanmalı |
| `sensorsTask` (3 sensör sürücüsü), `usdLogTask`, `usdWriteTask` | 1200–1800 B | 712–960 B + özyineleme | sınırsız | En kötü yol özyinelemeli bir çağrı döngüsüne ulaşıyor: `usddeck` görevlerinde FatFs dizin/küme işlemleri (`f_open` → `dir_register` → … → `create_chain`), `sensorsTask`'ta `pvPortMalloc` → `vApplicationMallocFailedHook` → `ledSet` → `syslinkSendPacket` zinciri (yine `LED_BLUE_NRF` dalı, yol duyarsızlığı olası). Özyineleme derinliği elle doğrulanmalı |
| `osdTask` (BigQuad) | 600 B | – | bilinmiyor | `CONFIG_DECK_BIGQUAD_ENABLE_OSD` kapalı; çağrı derlemeye girmiyor, metinsel keşifle listelendi |

Ayrıca `pmTask` dışında 8 görevin stack'i normal çalışmada yeterli olduğu hâlde yalnız **hata işleyici yolunda** (`ASSERT` → `assertFail` → hata kaydı) aşılmaktadır
(`esqa:rtos.task-stack-fault-path`, orta): bir doğrulama en derin noktada tetiklenirse hata kaydının kendisi stack'i
taşırabilir. Bu bir tasarım kararıdır; tetiklenme olasılığı ve sonucu (zaten sıfırlamaya gidilmesi) proje ekibince
değerlendirilmelidir.

### B.7 Kod kalitesi

| Ölçüt | Değer |
|---|---|
| MISRA C:2012 kural durumu (175 kural) | karar verilen 161: uyumlu 95 · ihlal 65 · sapma 1 → kural bazında %59,6; manuel inceleme gerektiren 14 |
| MISRA ihlal kayıtları (tüm araçların MISRA eşlemeleri) | Mandatory 41 (Rule 9.1: 32, 17.3: 7, 21.17: 2) · Required 4391 · Advisory 1663 |
| En sık MISRA kuralları | 10.4 (596), 15.5 (531), 17.7 (394), 12.1 (317), 10.1 (288) |
| Derleyici uyarısı | 3376 |
| Ölü kod / kullanılmayan | 618 bulgu; çağrı grafiğinde hiç çağrılmayan 301 fonksiyon |
| Döngüsel karmaşıklık | ortalama 2,92; eşiği aşan 96 fonksiyon; en yüksek: `updateQueuedMeasurements` (`estimator_ukf.c`, 58), `validUtf8` (47), `healthRunTests` (36), `usdWriteTask` (34), `postTransitionActions` (34) |
| Kod tekrarı | %9,37 (541 kod klonunda 4549 satır); 219 veri tablosu klonu (584 satır) orana katılmaz |
| Yorum oranı | %31,1 |

Mandatory ihlallerden **Rule 9.1** (başlatılmamış değişken okuması) ve **Rule 17.3** (bildirimsiz fonksiyon
çağrısı) MISRA hedeflenmese de hata göstergesidir: 17.3 ihlalleri yaklaşık `autoconf.h` nedeniyle seçeneğe bağlı
bildirimlerin görünmemesinden de kaynaklanabilir (gcc `-Wimplicit-function-declaration`, 7 yüksek bulgu).

### B.8 Mimari

18 modül, 2493 fonksiyon, 5314 çağrı kenarı; en yüksek fan-in 157, en yüksek fan-out 41. Dört döngüsel bağımlılık:

| Tür | Döngü |
|---|---|
| include | `param.h` ↔ `param_logic.h` |
| include | `controller_indi.h` ↔ `position_controller_indi.h` |
| include | `DTR_handlers.h` ↔ `token_ring.h` |
| modül | `src/deck/api` ↔ `src/drivers/src` |

Mimari kategorisinin skoru yüksektir (98,7): kod tabanının büyüklüğüne göre döngü sayısı azdır. Modül döngüsü
(kart API'si ↔ sürücüler) katmanlı mimari açısından incelenmeye değer.

### B.9 Eşzamanlılık

| Bulgu | Sayı |
|---|---|
| Görev ↔ görev veri yarışı (`esqa:conc.task-task-race`) | 74 |
| ISR ↔ görev veri yarışı | 11 |
| ISR içinden ISR-güvenli olmayan FreeRTOS çağrısı | 7 |
| Atomik olmayan (bölünebilir) okuma | 4 |
| `volatile` eksikliği | 9 |

228 paylaşılan değişkenin 46'sı yalnız başlatma fonksiyonlarında (324 fonksiyon: `*Init`, `*Setup` ve yalnız
onlardan çağrılanlar) ve görev oluşturma ile sıralı biçimde yazıldığı için yarış sayılmadı: bunları `systemTask`
başlatır ve değişkene erişen görevleri yine `systemTask` (ya da onun oluşturduğu görevler) oluşturur. Beş
değişkende başlatma fonksiyonu çalışma zamanında başka bir görevden yeniden çağrılır ve yazma sıralı değildir;
esqa bunları yarış olarak raporlar ve mesajda nedenini belirtir: kontrolcü/kestirici değiştirildiğinde
`stabilizerTask` içinden çağrılan `controllerInit()` (`currentController`), `estimatorKalmanInit()` (`coreParams`) ve
`sensfusion6Init()` (`isInit`); iki görevin tembel olarak çağırdığı `crc32ContextInit()` (`crcTableInitialized`);
her servis görevinin kendi başında çağırdığı `crtpInitTaskQueue()` (`queues[]`, `crtpRxTask` okurken). Kalan yüksek önemdeki yarışlar arasında `sensfusion6.c`'nin
`integralFB*` ve `q0..q3` durum değişkenleri, CRTP istatistik sayaçları, `crtp_mem.c` `nrOfHandlers` ve konsol
tamponu `messageToPrint` vardır. Bunların bir kısmı tasarım gereği tek yazarlıdır (ör. tahmin görevi yazar, log
görevi okur); 32 bit hizalı bir değişkenin Cortex-M4'te tek yazar/çok okur kullanımı bölünmez ancak birden çok
değişkenden oluşan bir durumun (kuaterniyon) tutarlı okunması garanti değildir. Her biri kod okunarak triage
edilmelidir.

### B.10 Elle doğrulanmış bulgular

Aşağıdaki bulgular kaynak kod okunarak doğrulanmıştır. Satır numaraları `2231bbf` commit'ine aittir.

**Doğru pozitifler**

| Dosya:satır | Araç / kural | Önem | Açıklama | Önerilen düzeltme |
|---|---|---|---|---|
| `src/hal/src/sensors.c:164` | gcc `-Wanalyzer-null-dereference` (+ gcc `-Wnull-dereference`) | yüksek | `findImplementation()` eşleşme bulamazsa `NULL` döner; dönüş değeri denetlenmeden `activeImplementation->init()` çağrılır (yapılandırma / platform bilgisi bozuksa HardFault) | `NULL` denetimi ve güvenli varsayılan uygulama veya kontrollü hata durumu |
| `src/drivers/src/lh_bootloader.c:145` | clang `core.UndefinedBinaryOperatorResult` | yüksek | I²C okuması başarısız olursa `flashStatus` hiç yazılmaz, ardından `while ((flashStatus & 0x01) != 0)` başlatılmamış değeri okur; `status` dönüş değeri döngü koşulunda kullanılmaz | `flashStatus` başlangıç değeri ve okuma hatasında döngüden çıkış |
| `src/modules/src/crtp_localization_service.c:241` | gcc `-Wstringop-overflow` | yüksek | `quatdecompress(item->quat, (float *)&ext_pose.quat.q0)` 16 bayt yazar; hedef 4 baytlık `q0` alanıdır. Yapı yerleşimi nedeniyle pratikte `q0..q3`'e yazar ama C açısından tanımsız davranıştır | Kuaterniyonun dizi üyesine (`ext_pose.quat.q`) veya dört ayrı argümana yazılması |
| `src/modules/src/p2pDTR/queueing.c:85` | gcc `-Wanalyzer-null-dereference` | yüksek → düşük risk | Geçersiz kuyruk adında `getQueueHandler()` `ASSERT(0)` sonrası `NULL` döner; `ASSERT` geri dönerse `NULL` çözümlenir | `assertFail` `noreturn` olarak işaretlenmeli veya çağıran `NULL` denetlemeli |
| `src/modules/src/param_logic.c:694` | clang `insecureAPI.strcpy` | yüksek → orta risk | Sınırı denetlenmeyen `strcpy`/`strcat` zinciri (B.5) | `snprintf(key, KEY_LEN, ...)` ve uzunluk denetimi |
| `src/deck/drivers/src/lpsTdoa3Tag.c:215` | clang `security.ArrayBound` | yüksek | Döngü sayısı telsizden gelen `packet->header.remoteCount`'tan okunur, paket tamponunun boyutuyla karşılaştırılmaz; bozuk veya kötü niyetli bir UWB paketi tamponun dışını okutur | `remoteCount` paket uzunluğuna göre sınırlanmalı |
| `src/drivers/src/ws2812_cf2.c:237` | clang `UndefinedBinaryOperatorResult` | yüksek → düşük risk | DMA kesmesinde ne `HTIF` ne `TCIF` setse `buffer` başlatılmadan kullanılır (uyarı `#pragma` ile kapatılmış) | Bayrak yoksa erken dönüş |
| `src/drivers/src/lh_bootloader.c:145` | clang `UndefinedBinaryOperatorResult` | yüksek → orta risk | `lhblFlashReadStatus()` başarısız olursa `flashStatus` yazılmadan döngü koşulunda okunur; dönüş değeri denetlenmez | `status` denetimi, `flashStatus` başlangıç değeri |

**Yanlış pozitifler ve alınan aksiyon**

| Dosya:satır | Araç / kural | Neden yanlış pozitif | Aksiyon |
|---|---|---|---|
| `src/hal/src/pm_stm32f4.c` (`pmTask`) | `esqa:rtos.task-stack-overflow` | En kötü yol `ledSetForce` → `syslinkSendPacket` üzerinden gider; bu dal yalnız `LED_BLUE_NRF` için alınır, `pmTask` ise LED dizilerini `CHG_LED` (`LED_BLUE_L`) üzerinde çalıştırır. Statik analiz yol duyarsızdır | `esqa.yml` bastırması (gerekçe, yazar, son geçerlilik 2027-06-30); hedefte high-water-mark ile doğrulanana kadar geçici |
| `src/deck/drivers/src/usddeck.c:877-883` | gcc `-Wanalyzer-out-of-bounds` (5 bulgu) | `filename[NUL-1]` / `[NUL-2]` erişimi için `NUL ≥ 2` gerekir: yapılandırma ayrıştırıcı ada her zaman `"00"` ekler (satır 602-604) ve yazma görevi yalnız başarılı ayrıştırmadan sonra oluşturulur | `esqa.yml` bastırması (gerekçeli, son geçerlilik 2027-06-30) |
| `src/drivers/src/eeprom.c:218` | clang `conditional-uninitialized` | `status`, en az bir kez dönen `for (retry = 0; retry < 10; ...)` döngüsünde atanır | Triage önerisi: yanlış pozitif (döngüyü `do/while`'a çevirmek uyarıyı da kaldırır) |
| `src/deck/drivers/src/bccam_uart_link.c:506-550` | semgrep `esqa-protocol-tainted-index` (5) | İndeks `uint8_t handle`; dizi 256 elemanlı olduğundan her değer geçerlidir | Triage önerisi: yanlış pozitif |
| Kriptografik yazmaç kodu (25 eşleşme) | gitleaks `generic-api-key` | `CRYP_KeyInitStruct->CRYP_Key1Left` gibi C tanımlayıcıları "anahtar" olarak eşleşiyordu | esqa'da kalıcı düzeltme: C tanımlayıcısına/üye erişimine işaret eden genel eşleşmeler elenir (raporda sayısıyla not edilir) |
| `ledShowFaultPattern` → `ledSetForce` → `syslinkSendPacket` ISR zinciri | `esqa:conc.isr-unsafe-call` | `ledShowFaultPattern` yalnız `LED_GREEN_L/R`, `LED_RED_L/R` ve `LED_BLUE_L`'yi kullanır; `ledSetForce` içindeki `syslinkSendPacket` dalı yalnız `LED_BLUE_NRF` için alınır | esqa'da kalıcı düzeltme: kesme yolunda sabit argümanlar `if (param == C)` koşullarına taşınır (`docs/03` §8.5); 7 ISR bulgusu ve aynı yoldan gelen 5 orta önemli eşzamanlılık bulgusu kalktı, yüksek önemli bulgu 104 → 97 |
| `sensfusion6.c` `qw`…`qz`, `integralFB*` (7 yüksek, 8 orta) | `esqa:conc.task-task-race` | `systemTask`'ın yolu `estimatorFunctions[e].deinit()` çağrısından geçer; bu üye her satırda `NOT_IMPLEMENTED` (`NULL`), `.update` fonksiyonları yalnız `stabilizerTask`'ta çalışır | esqa'da kalıcı düzeltme: tablo üyesi üzerinden çağrı yalnız o üyenin fonksiyonlarına çözülür (`docs/03` §8.5); yüksek önemli bulgu 97 → 90 |
| `console.c:495` `messageToPrint` (yüksek) ve `console.c:155` | `esqa:conc.task-task-race` | `consolePutcharFromISR` erişimi `xSemaphoreTakeFromISR(synch)` ile korur; `consoleSendMessage` yalnız `synch` alınmışken çağrılır | esqa'da kalıcı düzeltme: `xSemaphoreTakeFromISR`/`GiveFromISR` kilit sayılır, her çağrısı kilit altında olan fonksiyonun erişimleri korumalıdır (`docs/03` §13). Aynı yayılımla `log.c` (`logTOCProcess`, `logCreateBlockV2` yalnız `logTask`'ta `logLock` altında), `ledseq.c` (`updateActive` yalnız `ledseqMutex` altında), `cfassert.c` (`storeAssertFileData` `portDISABLE_INTERRUPTS()` sonrası) ve `usddeck.c:498` (erken `return` öncesi bırakma) bulguları kalktı; yüksek önemli bulgu 90 → 89 |
| `i2cdev.c:98`, `pca9685.c:136/147`, `math3d.h:386` | cppcheck `uninitvar` | `i2cdrvCreateMessageIntAddr()` okuma tamponunu `const uint8_t *` alır (DMA yazar; cppcheck `const`'a bakıp okunduğunu varsayar); `pca9685setDuties()` için cppcheck `nChan = 0` varsayar, o zaman gönderilen uzunluk da 0'dır; `mrows()` matrisin her satırını `vstoref()` ile doldurur, cppcheck işaretçi üzerinden yazmayı izlemez | Triage önerisi: yanlış pozitif (i2cdev için asıl kusur `const` bildirimi) |
| `mem.c:89` `nrOfHandlers` | `esqa:conc.task-task-race` | Kayıtlar `deckInit` sırasında, `memTask` oluşturulmadan (`crtpMemInit`) önce yapılır; çağıranlardan `deckctrl_getNextDeck` ve `owBackendGetNextDeck` linker bölümündeki sürücü tablosu üzerinden çağrıldığı için esqa onları başlatma kodu olarak tanımaz | Triage önerisi: yanlış pozitif |

Kilit modelindeki bir hata da bu sırada düzeltildi: `xSemaphoreGive` (`xQueueGenericSend`) yalnız fonksiyon gövdesinde
**daha önce gezilen** bir alma varsa bırakma sayılıyordu. Gövde kaynak sırasıyla gezilmediği için iç bloklardaki bazı
bırakmalar kayboluyor ve sonraki erişimler korumalı görünüyordu. Düzeltmeden sonra önceden gizli kalan gerçek bulgular
ortaya çıktı: `crtp_commander_high_level.c:360-362` (`stabilizerTask` `pos`/`vel`/`yaw`'ı `lockTraj` dışında yazar,
diğer görevler kilit altında okur), `crtp_commander_high_level.c:946` (`isBlocked`) ve `log.c:491` (zamanlayıcı geri
çağrısı `logBlockTimed`, `logLock`'u bıraktıktan sonra `logReset()` ile `logBlocks`'u siler).

### B.11 Araçların bulamadığı bir hata

`src/deck/drivers/src/usddeck.c:875-885`, SD kart günlük dosyasının adını iki haneli bir sayaçla artırır:

```c
switch (usdLogConfig.filename[NUL-1]) {
  case '9':
    usdLogConfig.filename[NUL-1] = '0';
    usdLogConfig.filename[NUL-2]++;      /* '9' + 1 == ':' */
    break;
  default:
    usdLogConfig.filename[NUL-1]++;
}
```

`"…99"` var olduğunda onlar hanesi `'9'`'dan `':'`'ya geçer. `:` FAT dosya adlarında geçersiz bir karakterdir;
`f_stat` başarısız olur, döngü biter ve `f_open(..., FA_CREATE_ALWAYS)` geçersiz adla başarısız olur. Sonuç: kartta
100 günlük dosyası biriktikten sonra **günlükleme sessizce durur.** Kod dil kuralları açısından doğrudur; hiçbir
statik analiz aracı bunu hata olarak görmez (karakter aritmetiği MISRA 10.x kurallarında yalnız tip uyarısı
üretir). Bu tür hatalar gereksinim tabanlı testle (ör. "100'den fazla oturumda günlükleme sürmelidir") veya kod
incelemesiyle bulunur. Bu örnek, otomatik analizin neden tek başına yeterli olmadığını gösterir.

### B.12 Değerlendirmenin esqa'ya katkısı

Crazyflie analizi, örnek proje üzerinde görünmeyen eksikleri ortaya çıkardı. Her biri genel bir düzeltme olarak
esqa'ya eklendi ve regresyon testiyle korunmaktadır.

| Sorun (ilk analiz) | Düzeltme | Etki |
|---|---|---|
| Görev oluşturma bir proje makrosuyla (`STATIC_MEM_TASK_CREATE`) sarıldığı için 49 görevin 24'ünün stack boyutu çözülemiyordu; 49 görevin hepsi "bilinmiyor" | Makro genişletme (`#`, `##`), metinsel ve derleme modeli sonuçlarının birleştirilmesi; `#endif` sonrası çağrının bildirim sanılması düzeltildi | 50 görevden 49'u çözülüyor; 40'ı "yeterli" |
| Statik görevler heap bütçesine ekleniyordu | Heap bütçesi yalnız heap'ten oluşturulan görevleri sayar; statik ayırmada idle/timer görevleri hariç | Yanlış "heap yetersiz" bulgusu kalktı |
| Kconfig `autoconf.h` olmadan 217 dosyada clang derleme hatası | `sources.generated_headers` | 83'e indi |
| `-mfp16-format`, `-funsigned-char` gibi bayraklar araçlara geçmiyordu | ABI/anlam bayrakları tüm araçlara aktarılır | `__fp16` hataları kalktı; gcc'nin analiz ettiği kod arttı (776 → 3921 bulgu; artış kapsam artışıdır) |
| `assert` zincirleri görevleri "taşma" gösteriyordu | Hata işleyici yolları ayrı hesaplanır (`task-stack-fault-path`, orta) | Normal çalışma ile hata yolu ayrıldı |
| gitleaks 25 C tanımlayıcısını gizli anahtar sandı | C tanımlayıcı filtresi | 25 → 0 yanlış pozitif; kritik bulgu 28 → 3 |
| SBOM yalnız 3 bileşen buluyordu; FatFs sürümü yanlış (R0.15), ST kütüphanelerine Crazyflie'nin GPL lisansı atanıyordu | ST SPL/USB, VL53L1, modül manifesti dedektörleri; FatFs revizyon tablosu düzeltildi; lisans kök dizinden miras alınmıyor | 10 bileşen, FatFs R0.14a, doğru lisanslar |
| Yalnız başlatmada yazılan değişkenler görev↔görev yarışı sayılıyordu | Başlatma fazı analizi; yazma yalnızca görev oluşturma ile sıralıysa (zamanlayıcıdan önce ya da erişen görevleri yazan görev oluşturduysa) yarış sayılmaz | 129 → 74 yarış (5'i çalışma zamanında yeniden başlatma) |
| MPU portlarına özgü CVE'ler, ağaçta MPU portu bulunduğu için uygulanabilir sayılıyordu | Uygulanabilirlik derlemede kullanılan porta göre | 2 CVE "uygulanamaz" |
| Heap şeması ilk bulunan dosyadan (`heap_1`) alınıyordu; kullanılmayan tüm portlar analize giriyordu | Port/heap seçimi (derleme veritabanı, include yolu, derleme tanımları) | `heap_4` (doğru); 411 dosya analiz dışı; ISR tablosundaki yinelenen işleyiciler kalktı |
| Önceki çalıştırmaların `.su` dosyaları yeniden okunuyordu | Yalnız bu çalıştırmada derlenen birimlerin çıktısı okunur | Stack analizinde derlenemeyen birim 341 → 18 (port seçimiyle birlikte) |
| `analyzers.misra: false` iken cppcheck önbelleği eski MISRA bulgularını geri getiriyordu | Önbellek anahtarı tüm analiz seçeneklerini içerir | MISRA kapatma beklenen şekilde çalışır |
| Kod tekrarı %54 görünüyordu (veri tabloları, yorum satırları) | Veri tablosu klonları ayrı sınıf; oran yalnız kod satırları | %9,37 |
| ISR'den güvensiz çağrı her ISR için ayrı ve zincirsiz raporlanıyordu | Çağrı yeri başına tek bulgu, tam zincirle | Doğrulanabilir bulgular |
| Fonksiyon tablosundaki denetleyiciler, `STATIC_MEM_TASK_CREATE` ile kaydedilen görevler ve `__attribute__((used))` fonksiyonlar "kullanılmıyor" görünüyordu (Klipper değerlendirmesinde bulundu, Kısım C) | AST'nin göremediği kullanımlar: makro argümanı, hatalı ayrıştırılan birim, aynı adın birden fazla tanımı, başlangıç öznitelikleri | 324 → 301 kullanılmayan fonksiyon |
| semgrep kurallarında kaynak/sınır denetimi kalıpları | Kural paketi iyileştirildi | Gerçek firmware'de yanlış pozitifler azaldı |
| Bulgu kimlikleri çalıştırmadan çalıştırmaya değişebiliyordu (özyineleme döngüsü seçimi) | Belirlenimci grafik dolaşımı | Değişmeyen kodda "0 yeni, 0 düzeltilen" |

İlk ve son analizin karşılaştırması:

| Ölçüt | İlk analiz | Son analiz |
|---|---|---|
| Kalite skoru | 50,3 | 49,1 (E) |
| Kritik bulgu | 28 | 3 (üçü de uygulanabilir CVE) |
| clang derleme hatası | 217 | 83 |
| Stack analizinde derlenemeyen birim | 341 | 18 |
| Görev / stack boyutu çözülemeyen | 49 / 24 | 50 / 0 (1 görev çağrı ağacı eksik) |
| SBOM bileşeni | 3 | 10 |
| Görev↔görev yarışı | 129 | 74 |
| gitleaks yanlış pozitif | 25 | 0 |
| Heap şeması | `heap_1` (yanlış) | `heap_4` |

Skorun hafif düşmesi beklenen bir sonuçtur: araçlar artık daha fazla kodu derleyip analiz edebildiği için daha fazla
(gerçek) bulgu üretir, yanlış pozitiflerin kalkması ise skoru yükseltir; ikisinin net etkisi küçüktür.

#### Yeni araç sürümleriyle tekrar (Aralık 2026)

Aynı commit ve yapılandırma, daha yeni araçlarla (cppcheck 2.22, LLVM/clang-tidy 23, GCC 16.2, Arm GNU Toolchain
15.3; macOS arm64) yeniden analiz edildi. İlk sonuç 7 kritik ve 146 yüksek bulguydu (araç sürümü kaynaklı artış:
cppcheck'in yeni denetimleri ve MISRA eklentisi). Artışın incelenmesi esqa'da şu genel düzeltmelere yol açtı:

| Bulgu | Kök neden | Düzeltme |
|---|---|---|
| 22 `objectIndex`, 5 `subtractPointers` (yüksek) | `.log`, `.param`, `.eventtrigger`, `.deckBackend` bölüm tablolarının `_log_start`…`_log_stop` gibi linker sembolleri arasında dolaşılması | Tanılamanın işaret ettiği tüm nesneler linker betiğinde atanmış sembollerse bulgu atlanır (§8.5) |
| `ow_syslink.c:136` `bufferAccessOutOfBounds` (kritik) | cppcheck 2.22, anonim union içinde anonim struct olan `OwSerialNum`'un `sizeof` değerini fazla hesaplıyor (8 bayt yerine); en küçük örnekle doğrulandı | `memcpy` boyutu ve tampon boyutu clang'ın yerleşimiyle doğrulanır; sığıyorsa atlanır |
| LLVM 20+ `security.ArrayBound`, GCC 16 tanılama biçimi, `_FORTIFY_SOURCE` başlıkları | Araçların yeni sürümleri | Bkz. kullanım kılavuzu §8.5 ve teknik mimari §3.3 |

Sonuç: 6 kritik (üçü uygulanabilir FreeRTOS CVE'si), 119 yüksek. Kalan üç kritik bulgu (`ow_syslink.c:84` iki kez,
`radiolink.c:261`) kaynak okunarak yanlış pozitif olarak sınıflandırıldı: `memcpy` uzunluğu `ASSERT()` ile
sınırlanıyor ve hiçbir çağıran sınırı aşmıyor; cppcheck assert'in başarısız olduğu dalı izliyor. Bunlar genel bir
filtreyle değil, `examples/crazyflie/esqa.yml` içinde gerekçeli ve süreli bastırma olarak kaydedildi; çünkü
Crazyflie'nin `assertFail()` fonksiyonu debugger bağlıyken geri döner ve sınır o durumda uygulanmaz. Aynı
değerlendirmede `token_ring.c:144` (`networkTopology.size == 0` iken `size - 1` = 255 indeksi) olası gerçek hata
olarak not edildi.

#### Derlemeli analiz (Aralık 2026)

Aynı commit, projenin kendi derleme sistemiyle (`make cf2_defconfig`, ardından
`bear --output compile_commands.json -- make`; Arm GNU Toolchain 15.3) derlendi ve
`examples/crazyflie/esqa.yml` ile `--no-build` olarak, derleme çıktıları kullanılarak analiz edildi. Derleme
uyarısız tamamlandı (proje `-Werror` kullanır).

| Ölçüt | Derlemesiz | Derlemeli |
|---|---|---|
| RAM (RAM + CCMRAM) | raporlanmadı | 158 900 / 196 608 B (%80,8): RAM 103 260 / 131 072 B (%78,8), CCMRAM 55 640 / 65 536 B (%84,9) |
| Flash | raporlanmadı | 306 088 / 1 032 192 B (%29,7) |
| `autoconf.h` | Kconfig varsayılanlarından yaklaşık | Kconfig'in ürettiği gerçek dosya |
| Stack analizinde derlenemeyen proje birimi | 26 | 7 |
| Kritik / yüksek bulgu | 6 / 119 | 3 / 117 |
| En kötü stack zinciri / `main` | 1632 B / 368 B | 1656 B / 368 B |
| Görev durumu (50 görev) | yeterli 40 · düşük marj 3 · sınırsız 5 · bilinmiyor 1 · taşma 1 | aynı |

RAM/Flash değerleri Crazyflie'nin kendi derleme çıktısıyla karşılaştırıldı (`RAM 102964`, `Flash 305688`). Fark,
projenin betiğinin saymadığı bölümlerden gelir: RAM'de `.nzds` (40 B) ve `._usrstack` (256 B), Flash'ta
`.isr_vector` (392 B) ve `.libc` (8 B). CCMRAM'in %84,9 dolu olması orta önemli bir bellek bütçesi bulgusudur.
Derlemesiz sütundaki bulgu sayıları yukarıdaki yeni araç sürümleriyle yapılan tekrardandır; kritik bulguların
6'dan 3'e inmesi, gerekçeli bastırmalardandır (yukarıda).

Derlemeli analiz esqa'da üç genel düzeltmeye yol açtı:

| Bulgu | Kök neden | Düzeltme |
|---|---|---|
| Derlemede olmayan 26 proje biriminde (Kconfig'de kapalı kart sürücüleri) `autoconf.h` bulunamadı | Derleme veritabanında olmayan dosyalara yalnız otomatik başlık dizinleri veriliyordu | Bu dosyalar veritabanının tüm include dizinlerini ve tüm birimlerde ortak tanım/bayrakları alır (kullanım kılavuzu §5) |
| `flapperConfig` için 34 görevli bir görev↔görev yarışı (yüksek) | `powerDistribution()` hem `power_distribution_quadrotor.c` (derlenir) hem `power_distribution_flapper.c` (derlenmez) içinde tanımlı; kod modeli ilk ayrıştırılan tanımı (flapper) tutuyordu | Aynı adlı tanımlardan derlemedeki tercih edilir (kod modeli ve stack çağrı grafiği) |
| Bellek sayfasında %0 dolulukta yedi bölge | Ortak F405 linker betiği diğer kartlar için `FLASHPATCH`, `EXTMEMB0..3` gibi `LENGTH = 0` bölgeler tanımlıyor | Uzunluğu 0 olan boş bölgeler listelenmez, adları nota yazılır |

Kalan 7 birim upstream'de de derlenmez (ör. `lhtesterdeck.c` tanımsız `DECK_USING_TX2`, `servo.c` kapalı bir
Kconfig seçeneğinin değerini kullanır). Derlemede olmayan dosyalar artık ayrıştırılabildiği için bu dosyalarda yeni
bulgular çıktı (ör. `sensors_bosch.c` başlatılmamış değer uyarıları). Bunlar CF2 yapılandırmasının derlemediği koda
aittir; esqa bu bulguları *derlemede yok* olarak işaretler (12 565 aktif bulgunun 1 028'i, bunların 12'si yüksek
önemli).

**cppcheck kapsamı.** Kanıt komutlarını Crazyflie'de çalıştırırken bir başlık bulgusunun komutu
`#error Unknown compiler` verdi. Ölçünce cppcheck'in 550 çeviri biriminden 441'ini hiç denetlemediği görüldü:
CMSIS (`cmsis_compiler.h`: 128 birim, `arm_math.h`: 300 birim) `__GNUC__` göremeyince durur, cppcheck da
birimi sessizce bırakır; esqa bu hatayı yok sayıyordu. Düzeltmeden sonra cppcheck araç zincirinin hedef
makrolarıyla çalışır (`docs/04` §3.3) ve `#error`'da duran birimleri notla bildirir. Yalnız VL53L1 (12 birim,
`vl53l1_types.h:53`, `NULL` tanımı beklenir) durmaya devam eder.

| | Önce | Sonra |
|---|---|---|
| cppcheck bulgusu | 6 229 | 29 508 |
| Aktif bulgu (tüm araçlar) | 12 557 | 36 572 |
| Kritik / yüksek (kalite kapısı) | 3 / 89 | 7 / 112 |
| cppcheck süresi | 18 sn | yaklaşık 70 sn |

Yeni görünen kodda iki yanlış pozitif kalıbı çıktı ve esqa'da düzeltildi (`docs/03` §8.5): 104 MISRA 17.3
raporu (`__ASM`, `__NOP()` ve `__asm` deyimleri, `__builtin_bswap*`) ve 6 `shiftTooManyBitsSigned`
(`arm_math.h`'de genişlikten küçük sağa kaydırma). 4 yeni kritik bulgu (`lh_bootloader.c:167`,
`syslink.c:152`, `usblink.c:86`, `cpx_uart_transport.c:134`) cppcheck'in `ASSERT(n <= MTU)` koşulunun yanlış
dalında `n = MTU + 1` varsaymasından gelir. `assertFail` hata ayıklayıcı bağlıyken döndüğü için bu yol gerçekten
vardır. Bunlar `queueing.c:85` ile aynı sınıftadır: doğru bulgu, düşük risk.

### B.13 Sınırlamalar

* İlk değerlendirme derlemesizdir: RAM/Flash raporu yoktu, `autoconf.h` yaklaşıktı. Derlemeli analizde (B.12) bu
  eksikler kapandı; derleme yapılandırmasının dışındaki 7 birimde stack analizi hâlâ eksiktir.
* Stack ve veri akışı analizleri yol duyarsızdır (B.10'daki `pmTask` ve `usddeck` örnekleri); işlev işaretçileri
  yalnız atamaları görülebildiğinde çözülür.
* Heap tahmini koşullu görev oluşturmayı (kart takılı mı) bilmez; üst sınırdır.
* CVE listesi esqa ile gelen çevrim dışı listedir; güncel tarama için `online: true` (OSV.dev) kullanılmalıdır.
* Eşzamanlılık analizi sezgiseldir; kilit sırası ve bellek modeli doğrulanmaz.
* Gereksinim ihlalleri (B.11) statik analizin kapsamı dışındadır.
* Elle doğrulama, en yüksek önemdeki bulgulardan bir örneklem üzerinde yapılmıştır; tüm 8654 bulgu tek tek
  incelenmemiştir.

### B.14 Sonuç

esqa, değiştirilmemiş ve derlenmemiş büyük bir FreeRTOS firmware'inde yaklaşık 80 saniyede tüm analiz alanlarında sonuç üretti;
elle doğrulanan yüksek önemli bulguların bir kısmı gerçek hatadır (`NULL` çözümleme, başlatılmamış okuma, tanımsız
davranış), bir kısmı yol duyarsızlıktan kaynaklanan yanlış pozitiftir ve gerekçe + son geçerlilik tarihiyle
yönetilmiştir. Aynı süreç AWDTMS'e Kısım A'daki adımlarla uygulanabilir; AWDTMS'in kendi derleme ortamı
kullanılabileceği için RAM/Flash ve stack sonuçları bu vaka çalışmasından daha eksiksiz olacaktır.

---

> **Uyarı.** Otomatik analiz sonuçları bir standarda (MISRA C, CERT C, IEC 61508, EN 50716, IEC 62443 vb.)
> uygunluğu **tek başına kanıtlamaz.** Araçlar kuralların yalnızca otomatik olarak karar verilebilir kısmını denetler;
> süreç, dokümantasyon, gereksinim izlenebilirliği, doğrulama ve geçerleme kanıtları ile bağımsız değerlendirme
> gerektiren maddeler manuel inceleme gerektirir. "Bulgu yok" sonucu hata olmadığını göstermez (bkz. B.11). Bu
> belgedeki skorlar ve sayılar karar destek bilgisidir; uygunluk beyanı yetkin kişilerce, standardın gerektirdiği
> kanıtlarla verilmelidir.

---

## Kısım C – Vaka çalışması: Klipper MCU firmware

### C.1 Proje ve seçilme nedeni

| Özellik | Değer |
|---|---|
| Proje | Klipper 3B yazıcı firmware'i (`github.com/Klipper3d/klipper`), GPL-3.0; yalnızca MCU tarafı (`src/`) |
| Sürüm | `master`, commit `f7e0207` |
| Yapı | RTOS yok: zamanlayıcı kesmeleri ve işbirlikçi görev döngüsü. 12 mimari aynı ağaçta (`src/avr`, `src/stm32`, `src/rp2040`, `src/atsam` …) |
| Yapılandırma | Kconfig. `autoconf.h` ve `out/board → src/<mimari>` bağlantısı derleme sırasında üretilir |
| Dış kod | `lib/` altında 9 STM32 ailesi dahil 30'dan fazla satıcı paketi; README "external library code" diyor |
| Host kodu | `klippy/chelper` (Python'dan cffi ile çağrılan C kütüphanesi) ve `scripts/` |

Crazyflie'nin tersine Klipper sıfır yapılandırma deneyimini ve genellemeyi zorlar. RTOS'suz, çok hedefli, Kconfig
kullanan bir projedir; içinde satıcı kodu ve host kodu da vardır. Aşağıdaki çalıştırmaların hepsi derleme
yapılmadan (`--no-build`) yapıldı.

### C.2 İlk deneme ve bulunan sorunlar

İlk deneme `esqa init` ve ardından `esqa analyze` ile yapıldı ve tamamlanamadı. Her sorun esqa'da genel bir
düzeltmeye dönüştü:

| Görülen | Neden | Düzeltme |
|---|---|---|
| Analiz çekirdek tarafından sonlandırıldı (OOM). Her cppcheck işçisi ~2,4 GB, MISRA eklentisi ~1,3 GB kullanıyordu; dosya başına döküm 300 MB, tek dosyada eklenti 62 s | `src/stm32/internal.h` dokuz ailenin başlığını `#if` ile seçiyor. cppcheck tüm dalların başlıklarını yüklüyor (birim başına 160 MB) | Yapılandırmaya göre include budama, aygıt paketleri için dosya düzeyinde katman, belleğe göre `-j` ([docs/04 §3.3](04-teknik-mimari.md#33-analizörler)) |
| `init` MCU olarak `STM32H7A3xx` ve `USE_HAL_DRIVER` önerdi | Aygıt başlıkları `lib/` altındaki satıcı paketlerinden okundu; HAL yokken tanım eklendi | MCU yalnız projenin kendi kanıtından (`.ioc`, linker betiği, `-D`); birden fazla aile varsa `mcu: null` ve aile listesi; HAL tanımı yalnızca HAL varsa |
| `lib/` birinci taraf sayıldı | Varsayılan kalıplar yalnız `vendor/`, `external/` … içeriyordu | README ifadesi, `.gitmodules` ve bilinen paket adlarıyla dış kod algılama; `esqa.yml` yoksa otomatik uygulanır |
| 425 "kullanılmayan fonksiyon" | `DECL_COMMAND(fn, …)` kaydı; eksik `autoconf.h` yüzünden clang'ın düşürdüğü çağrılar; mimari başına aynı adlı tanımlar; `.init3` bölümü | AST'nin göremediği kullanımlar ve başlangıç öznitelikleri ([docs/03 §8.5](03-kullanim-kilavuzu.md#85-bilinen-yanlış-pozitif-kalıpları)) |
| 3 kritik "buffer overflow" (`armcm_boot.c`) | `extern uint32_t _data_start` gibi linker sembolleri arasında kopyalama | Linker betiğinde atanan semboller üzerindeki sınır dışı uyarıları atlanır |
| 8 yüksek önemli MISRA 17.3 "örtük fonksiyon bildirimi" | `likely()`/`unlikely()` → `__builtin_expect`; cppcheck GCC yerleşiklerini tanımıyordu | cppcheck `--library=gnu` ile çalışır (Crazyflie ve demo bulguları değişmedi) |
| Yığın analizi notu "106 birim derlenemedi" | Notta neden yoktu | Proje/üçüncü taraf ayrımı ve ilk hata iletileri |
| F1 projelerinde `STM32F103xx` önerilirdi (CubeMX olmayan testte görüldü) | Yoğunluk ekli aileler (`STM32F103xB`) | Aygıt başlıklarından ek türetme; türetilemezse tanım yazılmaz |

### C.3 Sıfır yapılandırma

`esqa.yml` olmadan, tüm ağaç (12 mimari ve host kodu) üzerinde:

| Ölçü | Değer |
|---|---|
| Süre / en büyük süreç belleği | 37 s / 646 MB (ilk denemede OOM) |
| Kod | 272 dosya, 30,2 KLOC, 1593 fonksiyon |
| cppcheck | 82 include dizininden 71'i yola eklenmedi; 20 s |
| Üçüncü taraf | `lib/` otomatik işaretlendi (371 bulgu ayrıldı) |
| Bulgular | 8015 (yüksek 78, orta 4701, düşük 2818, bilgi 418; kritik yok) |
| Kullanılmayan fonksiyon | 425 → 13 |
| Skor | 55,8 (E) |

Sıfır yapılandırma sonucu bir başlangıç noktasıdır. Derlenmeyen mimariler ve host kodu bulguların büyük kısmını
üretir; `esqa init` bunlar için `exclude` önerisi ve hedef seçme notu yazar.

### C.4 Yapılandırılmış analiz (STM32F407)

[`examples/klipper/make_esqa_yml.py`](../examples/klipper/make_esqa_yml.py) STM32F407 + USB seri yapılandırması için
bir `esqa.yml` üretir:

* `autoconf.h` ve `board/*.h` sarmalayıcıları `sources.generated_headers` ile verilir;
* diğer mimariler, host kodu ve testler hariç tutulur;
* `lib/` üçüncü taraf olarak işaretlenir;
* `STM32F407xx` tanımlanır.

| Ölçü | Değer |
|---|---|
| Süre | 45 s |
| Kod | 117 dosya, 14,3 KLOC, 712 fonksiyon |
| cppcheck | 10,9 s. Aygıt paketinin etkin olmayan başlıkları (25 MB) katmanla gizlendi; budamalı ve budamasız bulgular aynı (2236 = 2236), yalnız cppcheck 22 s → 8 s |
| Bulgular | 3299 (yüksek 11, orta 1386, düşük 1659, bilgi 243; kritik yok) |
| MISRA C:2012 | 2039 ihlal. Klipper MISRA hedeflemez; değerlendirme bağlamı B.1'deki ile aynıdır |
| Skor | 64,9 (D): güvenlik 91,1, mimari 87,0, bellek 97,7, uyum 65,5, kalite 0 |
| Yığın | En kötü 280 B. Projenin 81 biriminden 17'si derlenemedi; bunlar F407 yapısına girmeyen dosyalar (`can.c`, `fdcan.c`, `n32g45x_adc.c` …) |

Yüksek önemdeki 11 bulgu:

* 4 karmaşıklık bulgusu (`gpio_peripheral` CCN 48);
* 4 koşullu başlatılmamış değişken (`usb_cdc.c`, `usb_canbus.c`; `desc` ile birlikte atanan `size`/`flags` deseni);
* 1 işaretli 31 bit kaydırma (`sensor_hx71x.c`);
* 2 gcc `-fanalyzer` NULL işaretçi bulgusu (`usbotg.c`, aynı yol).

Bu bulgular Crazyflie'deki gibi tek tek doğrulanmadı.

### C.5 Sınırlamalar

* Derleme yapılmadı: RAM/Flash kullanımı ve derleyici çıktısından yığın analizi yok. Yığın analizi esqa'nın kendi
  derlemesiyle yapıldı.
* `autoconf.h` tipik bir seçim listesinden yazıldı, Klipper'ın Kconfig'i çalıştırılmadı (indirilen depoda kod
  çalıştırılmadı). Gerçek bir `.config` bazı dosyaların derlenip derlenmeyeceğini değiştirir.
* Bulgular triage edilmedi. Sayılar, esqa'nın bu tür bir projede ne ölçtüğünü ve ilk çalıştırmanın ne kadar
  sürdüğünü göstermek içindir; kod kalitesi hakkında bir yargı değildir.

