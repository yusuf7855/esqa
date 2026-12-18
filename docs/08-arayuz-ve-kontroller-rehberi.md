# 08 – Arayüz ve kontroller rehberi

Bu rehber web arayüzünü ekran ekran anlatır. Her gösterge için dört şey yazılıdır:

* **ne gösterdiği**,
* **nasıl hesaplandığı**,
* **neden var olduğu**, yani gömülü yazılımda hangi riski görünür kıldığı,
* **değeri kötüyse ne yapılacağı**.

Son bölümde esqa'nın raporladığı bütün bulgu türlerinin kataloğu vardır.

Yapılandırma ayrıntıları (`esqa.yml`, komut satırı, bastırma sözdizimi) [03 – Kullanım kılavuzu](03-kullanim-kilavuzu.md)'ndadır.
Bir bulgunun bir mühendise nasıl kanıtlanacağı [07 – Sunum rehberi](07-sunum-rehberi.md)'nde anlatılır.

## İçindekiler

1. [İlk analiz: projeyi eklemek ve analizi izlemek](#1-ilk-analiz-projeyi-eklemek-ve-analizi-izlemek)
2. [Ortak öğeler: üst çubuk, analiz seçimi, önem ve güven](#2-ortak-öğeler)
3. [Genel Bakış](#3-genel-bakış)
4. [Kod Kalitesi](#4-kod-kalitesi)
5. [Mimari](#5-mimari)
6. [Bellek Analizi](#6-bellek-analizi)
7. [Güvenlik](#7-güvenlik)
8. [Standartlar](#8-standartlar)
9. [Bulgular ve bulgu ayrıntısı](#9-bulgular-ve-bulgu-ayrıntısı)
10. [Kaynak Kod, Geçmiş, Raporlar, Ayarlar](#10-kaynak-kod-geçmiş-raporlar-ayarlar)
11. [Analizörler: ne yapar, neden çalışır](#11-analizörler-ne-yapar-neden-çalışır)
12. [Kontrol kataloğu: her bulgu türü neden var](#12-kontrol-kataloğu-her-bulgu-türü-neden-var)

---

## 1. İlk analiz: projeyi eklemek ve analizi izlemek

### 1.1 Proje ekleme

**Projeler** sayfasında **Proje ekle**'ye basın. İki yol vardır.

| Yol | Ne zaman | Ne olur |
|---|---|---|
| **Sunucudaki dizin** | Kaynak kod sunucunun diskinde duruyorsa (ör. `docker compose` ile bağlanan `projects/` klasörü) | Dizin doğrudan analiz edilir. Dizin, sunucunun `ESQA_ALLOWED_ROOTS` ile izin verdiği bir klasörün altında olmalıdır; aksi hâlde istek reddedilir. Böylece arayüzü kullanan biri sunucudaki rastgele bir klasörü okutamaz. |
| **Git deposu (klonla)** | Kod bir git sunucusundaysa (GitHub, GitLab, kurum içi sunucu, `file://` ile yerel depo) | Depo adresi ve dal önce `git ls-remote` ile denetlenir. Yanlış adres ya da olmayan bir dal hemen hata verir. Klonlama ilk analizin **Hazırlık** adımında yapılır ve ilerleme panelinde görünür. Depo sunucunun çalışma alanına (`ESQA_WORKSPACE`) klonlanır; sonraki analizlerde yalnız `git fetch` yapılır. |

Formdaki seçenekler:

* **Varsayılan dal.** Analizlerin çektiği daldır. **Analizi Çalıştır → Seçenekler** menüsünden tek bir analiz için
  başka bir dal ya da commit seçilebilir.
* **Görünen ad.** Arayüzde görünen addır. Analizler bu adı değiştirmez; `esqa.yml`'deki `name` yalnız ad
  verilmemişse kullanılır.
* **Ekledikten sonra analizi başlat** (varsayılan açık). Proje eklenir eklenmez ilk analiz başlar ve proje sayfasına
  geçilir.
* **Depodaki derleme komutunu çalıştır** (git deposunda varsayılan kapalı). Derleme komutu deponun kendi
  `esqa.yml` dosyasındaki `build.command`'dır ve sunucuda kod çalıştırır. Bu yüzden yalnız güvendiğiniz depolarda
  açın. Kapalıyken RAM/Flash ve stack göstergeleri boş kalır; diğer bütün analizler çalışır.
* **Özel depolar.** Sunucunun git kimlik bilgisi tanımlı olmalıdır: SSH anahtarı ya da git kimlik bilgisi
  yardımcısı. Sunucu şifre sormaz (`GIT_TERMINAL_PROMPT=0`); kimlik bilgisi yoksa hata hemen döner. Depo adresine
  yazılmış bir `kullanıcı:şifre@` kısmı ilerleme mesajlarında gösterilmez.

> **Örnek depo ile deneme.** Depodaki örnek projeyi git deposu olarak eklemek için:
>
> ```bash
> cp -r samples/demo-firmware projects/demo-firmware-repo
> cd projects/demo-firmware-repo && git init -b main && git add -A && git commit -m demo
> ```
>
> Ardından arayüzde **Git deposu (klonla)** seçin ve adresi `file:///<esqa klasörü>/projects/demo-firmware-repo`
> olarak girin. Dal `main`'dir. Örnek projenin derleme komutu güvenilirdir; derleme kutusunu açabilirsiniz. Analiz
> birkaç saniye sürer.

### 1.2 Analiz ilerleme paneli

Analiz başlayınca proje sayfalarının en üstünde **Analiz sürüyor** paneli açılır. Panel sunucunun canlı olay akışını
(`GET /api/runs/{id}/events`, Server-Sent Events) izler. Sayfa yenilense ya da başka bir tarayıcıdan açılsa bile
aynı durumu gösterir.

| Bölüm | Anlamı |
|---|---|
| **İlerleme çubuğu ve yüzde** | Analizin genel ilerlemesi. Yüzdenin %5–90 arası, analizör sayısına göre ilerler: her biten analizör eşit pay ekler. Uzun süren bir analizör çalışırken (büyük projede cppcheck MISRA dakikalar sürebilir) çubuk bir süre aynı yerde kalır; bu bir takılma değildir, **Son mesajlar** akmaya devam eder. Hazırlık adımında süre önceden bilinmediği için çubuk üzerinde kayan bir şerit görünür. |
| **Geçen süre / kalan ≈** | Geçen süre analizin başından beri sayılır; kuyrukta bekleme sayılmaz. Kalan süre, o ana kadarki hıza göre kabaca hesaplanır: `geçen / ilerleme − geçen`. Paralel çalışan analizörlerin süreleri farklı olduğu için yalnız yaklaşık bir değerdir. |
| **5 aşama** | 1. *Hazırlık*: kuyruk, depo klonlama/güncelleme, `git:` karşılaştırma tabanının geçici ağaçta analizi, dosya taraması. 2. *Analizörler*: bağımsız olanlar paralel çalışır. 3. *Birleştirme*: aynı hatanın farklı araçlardan gelen kopyaları tek bulgu olur, bastırmalar ve triage kararları uygulanır, önceki analizle karşılaştırılır. 4. *Uyumluluk ve skor*: standart kontrolleri, kalite skoru ve kalite kapısı. 5. *Kayıt*: sonuç veritabanına yazılır, sayfalar yenilenir. |
| **Analizörler listesi** | Her analizörün durumu. Simgeler: kesik daire *sırada*, dönen simge *çalışıyor*, yeşil tik *bitti* (bulgu sayısı ve süresiyle), kırmızı *hata* (hata metni altında), sarı üçgen *araç kurulu değil*. Bir analizörün üzerine gelince ne yaptığı ve neden çalıştığı görünür (§11). Bu analizde kapalı olanlar (seçenek ya da `esqa.yml` ile) ayrı bir listede durur. |
| **Ham bulgu** | Analizörlerin raporladığı bulguların birleştirmeden önceki toplamıdır. Birleştirme ve bastırmadan sonra sayfalarda görünen aktif bulgu sayısı bundan küçüktür. |
| **Son mesajlar** | Sunucunun son 15 durum mesajı, başlangıçtan geçen saniyeyle. Örneğin "depo klonlanıyor", "cppcheck tamamlandı (467 bulgu, 1.38s)". |
| **Durdur** | Analizi iptal eder. Çalışan harici araç bir sonraki denetim noktasında durdurulur; analiz *iptal edildi* olarak kaydedilir. |
| **Sonuç özeti** | Bitince kalite skoru, kalite kapısı sonucu ve toplam süre görünür. Hata olursa sunucunun hata mesajı ve sık nedenler listelenir. **Kapat** paneli gizler; üst çubuktaki küçük ilerleme göstergesine tıklayınca panel yeniden açılır. |

Neden var: büyük bir projenin ilk analizi dakikalar sürebilir. İlerleme görünmezse kullanıcı analizin çalışıp
çalışmadığını bilemez, gereksiz yere yeniden başlatır ve sunucuya iki kat yük bindirir. Panel her adımda ne
yapıldığını göstererek bunu önler. Ayrıca hangi aracın kurulu olmadığını ya da hata verdiğini, sonuçlara
bakmadan önce görünür kılar: çalışmayan bir analizörün bulamadığı hata "temiz" demek değildir.

---

## 2. Ortak öğeler

### 2.1 Üst çubuk

* **Proje adı ve not harfi**, ardından **MCU**, **dal** ve **commit** gelir. Commit'in yanındaki `*`, analiz edilen
  çalışma ağacında commit edilmemiş değişiklik olduğunu gösterir; o analiz bir commit'i tam olarak temsil etmez.
* **Analiz seçici**: sayfalar varsayılan olarak son tamamlanan analizi gösterir. Eski bir analiz seçilince bütün
  sayfalar o analize geçer ve adres çubuğuna `?run=<kimlik>` eklenir. Bu bağlantı paylaşılabilir.
* **Rapor Al**: seçili analizin PDF, HTML, JSON, SARIF, GitLab, JUnit, CycloneDX, CSV ya da Markdown raporu (§10.3).
* **Analizi Çalıştır**: yeni analiz başlatır. Ok düğmesindeki seçenekler:
  * **Karşılaştırma tabanı (baseline).** "Yeni" ve "düzeltilmiş" bulgular buna göre belirlenir. *Otomatik*, aynı
    daldaki önceki analizi alır. *Git: … merge-base* ise hedef dalın ortak atasını geçici bir ağaçta yeniden analiz
    eder; birleştirme isteğinde en doğru karşılaştırma budur ama analiz iki kat sürer.
  * **Dal / commit** (yalnız git projelerinde).
  * **Projeyi derle.**

### 2.2 Önem ve güven

Her bulgunun bir **önem** derecesi vardır. Önem her yerde hem renkle hem metinle yazılır; renk körlüğünde de
okunabilsin diye.

| Önem | Ne demek | Örnek |
|---|---|---|
| Kritik | Sömürülebilir ya da kesin çökme | Dış veriyle tetiklenen tampon taşması, kodda gizli anahtar, kesin görev stack taşması, kritik CVE |
| Yüksek | Büyük olasılıkla hatalı davranış | NULL erişimi, başlatılmamış değişken, veri yarışı, `strcpy` |
| Orta | Kural ihlali ya da risk | MISRA *Required* ihlali, yüksek karmaşıklık, düşük stack marjı |
| Düşük | Bakım ve stil | MISRA *Advisory*, küçük stil sorunları |
| Bilgi | Bilgilendirme | Bu yapılandırmada uygulanamayan CVE, kullanılmayan `#include` |

**Güven** (yüksek / orta / düşük) bulgunun doğru olma olasılığını gösterir:

* **Yüksek:** iki bağımsız araç aynı satırda aynı hatayı bulmuştur, ya da araç adım adım bir hata yolu göstermiştir.
* **Düşük:** sezgisel uyarılardır (ör. clang'ın "başlatılmamış olabilir" uyarısı).

Skor hesabında güven bir çarpandır: yüksek ×1,0, orta ×0,8, düşük ×0,4. Neden var: bütün uyarılara aynı ağırlığı
vermek, gürültünün gerçek hataları gölgelemesine yol açar.

### 2.3 Aktif, üçüncü taraf, derlemede yok

* **Aktif bulgu:** açık ya da *onaylandı* durumundaki birinci taraf bulgudur. Skor ve kalite kapısı yalnız bunlarla
  hesaplanır.
* **Üçüncü taraf:** FreeRTOS, CMSIS, HAL gibi satıcı kodundaki bulgulardır. Ayrı sayılır ve skora girmez; bu kodu
  ekip değiştirmez. Satıcı kodundaki güvenlik açıkları ise *Bilinen açık taraması* ile ayrıca izlenir.
* **Derlemede yok:** derleme veritabanında (`compile_commands.json`) olmayan, yani üründe derlenmeyen dosyalardaki
  bulgulardır. Gizlenmez ve skora girer, ama ayrıntı panelinde işaretlenir. Örnek: başka bir kart için yazılmış
  sürücü.

---

## 3. Genel Bakış

Projenin tek sayfalık özetidir. Bir yöneticinin ya da denetçinin ilk bakacağı yer burasıdır.

| Gösterge | Nasıl hesaplanır | Neden var | Kötüyse |
|---|---|---|---|
| **Kalite skoru (0–100) ve not** | Beş alt skorun ağırlıklı ortalaması: güvenlik %30, kalite %25, bellek %15, mimari %15, uyumluluk %15. Her alt skor `100 × e^(−ceza yoğunluğu / ölçek)`; ceza yoğunluğu, bulgu cezalarının KLOC'a bölümüdür. Açık kritik güvenlik bulgusu varsa genel skor en fazla 59 olur. Notlar: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, E ≥ 40, F < 40. Tam formül: [03 §9](03-kullanim-kilavuzu.md#9-kalite-skoru). Kartın sağ üstündeki ünlem simgesinin üzerine gelince bu analizin hesabı adım adım tablo olarak görünür. | Projeleri ve sürümleri tek bir sayıyla karşılaştırmak için. Kod boyutuna bölündüğü için büyük ve küçük projeler karşılaştırılabilir. | Hangi alt skorun düşük olduğuna bakın (Genel kalite kartı). Skor bir *karşılaştırma aracıdır*, tek başına "iyi/kötü yazılım" kararı değildir. Örneğin MISRA'yı hedeflemeyen bir projede MISRA ihlalleri kalite skorunu sıfıra çeker. |
| **Genel kalite (alt skorlar)** | Güvenlik, kalite, mimari, bellek ve uyumluluk alt skorları, ağırlıklarıyla. "Ağırlığı diğer bileşenlere dağıtıldı" notu, o alt skorun hesaplanamadığını gösterir; örneğin hiçbir standart kontrolü karara bağlanamamışsa uyumluluk. | Düşük skorun hangi alandan geldiğini göstermek için. | İlgili sayfaya gidin. |
| **Aktif bulgu** | Açık ve onaylanmış birinci taraf bulgular. Altındaki fark, önceki analize göredir. | İş yükünün büyüklüğü. | Bulgular sayfasında önce kritik ve yüksekleri ele alın. |
| **Kritik güvenlik açığı** | Güvenlik kategorisindeki kritik bulgular. | Tek bir kritik açık bile ürünü sahada saldırıya açık bırakır; skor tavanı da bu yüzden vardır. | Hemen düzeltilmeli ya da gerekçeyle triage edilmeli. |
| **MISRA ihlali** | cppcheck MISRA eklentisinin aktif bulguları. | MISRA C:2012, otomotiv, raylı sistem ve savunmada istenen kodlama standardıdır. | Standartlar sayfasındaki kural matrisinden en çok ihlal edilen kurallara bakın. Advisory kurallar bir GRP ile kapsam dışı bırakılabilir. |
| **RAM / Flash kullanımı** | Linker betiğindeki bölgelerin ELF'e göre doluluğu. Yalnız proje derlendiyse dolar. | RAM %80'i aşınca stack ve heap için güvenli pay azalır; Flash dolarsa güncelleme ve yeni özellik sığmaz. | Bellek sayfasında en büyük modüllere ve sembollere bakın. |
| **Kalite trendi / Bulgu trendi** | Son 30 analizin skoru ve önem dağılımı. Bir noktaya tıklayınca o analiz açılır. | Kalitenin sürümler boyunca iyiye mi kötüye mi gittiğini gösterir. Aynı commit'te değişim varsa, değişen kod değil analiz ayarlarıdır. | Ani artışı Geçmiş sayfasında iki analizi karşılaştırarak bulun. |
| **Önem dağılımı** | Aktif bulguların önem derecelerine dağılımı. Bir dilime tıklayınca Bulgular sayfası o filtreyle açılır. | | |
| **Bellek** | Bölge doluluk çubukları; dikey çizgi uyarı eşiğidir (varsayılan %80). Altında en kötü fonksiyon yığını ve FreeRTOS görev sayısı; taşma riski olan görev varsa sayısı kırmızıyla yazılır (ör. "5 · 1 görevde taşma riski"). | | |
| **Standart uyumu** | Seçili standartların durumu: uyumlu, kısmi, uyumsuz, değerlendirilmedi. | Denetimde hangi standardın hangi kontrolünün eksik olduğunu gösterir. | Standartlar sayfası. |
| **Kalite kapısı (merge kontrolü)** | `quality_gate` koşulları, gerçek değer ve sınırla birlikte. Varsayılan: baseline'a göre **yeni** kritik ya da yüksek bulgu yok, gizli bilgi yok. | Eski teknik borcu cezalandırmadan *yeni* hata eklenmesini engeller. CI'da birleştirme isteğini durduran kural budur. | Engelleyen bulgular kartta listelenir. |
| **Kritik ve yüksek önemli bulgular** | En önemli bulgular. Satıra tıklayınca ayrıntı açılır. | | |

---

## 4. Kod Kalitesi

| Gösterge / sekme | Ne gösterir | Neden var |
|---|---|---|
| **Kalite alt skoru, kod satırı, fonksiyon** | Kalite kategorisinin skoru ve ölçek bilgisi (yorum ve boş satır hariç kod satırı). | Skorun hangi kod boyutuna göre hesaplandığını gösterir. |
| **MISRA ihlali** | Kural bazında MISRA C:2012 ihlalleri. Kategori (*Mandatory / Required / Advisory*) ve sayıyla. Yalnız aktif, birinci taraf bulgular sayılır; bu yüzden kural sayılarının toplamı üstteki MISRA ihlali sayısına eşittir. Üçüncü taraf koddaki ya da bastırılmış ihlaller bu grafiğe girmez. | Hangi kuralın çok ihlal edildiğini görmek, ekip içi kodlama eğitimini ya da GRP kararını yönlendirir. |
| **Derleyici uyarısı** | GCC uyarıları, seçenek bazında (`-Wconversion`, `-Wshadow` …). Her uyarının seviyesi gösterilir: `-Wall`, `-Wextra` ya da katı set. | Derleyici kodu en doğru anlayan araçtır; uyarıların çoğu tanımsız davranış ya da mantık hatasıdır. Kendi derlemenizde görmediğiniz uyarılar, esqa'nın geniş uyarı setinden gelir. Grafik yalnız aktif uyarıları sayar, bu yüzden toplamı üstteki *Derleyici uyarısı* sayısına eşittir. |
| **clang-tidy denetimleri** | bugprone, CERT, clang-analyzer ve misc denetimleri. Derleyici uyarıları grafiği gibi yalnız aktif bulguları sayar: başka bir aracın aynı satırdaki bulgusuyla birleşen, bastırılan ya da üçüncü taraf koddaki uyarılar grafiğe girmez. | Clang Static Analyzer kodu sembolik yürütür ve hatanın yolunu adım adım gösterir. |
| **Ort. karmaşıklık / Karmaşıklık sekmesi** | Fonksiyon başına döngüsel karmaşıklık (CCN) dağılımı ve en karmaşık fonksiyonlar. Eşikler `thresholds.ccn_warning` / `ccn_error`; varsayılan 10 / 20. | CCN, bir fonksiyonun bağımsız yol sayısıdır: tam dal kapsamı için en az o kadar test gerekir. Yüksek CCN hata olasılığını artırır; IEC 61508 ve ISO 26262 karmaşıklık sınırı ister. |
| **Kod tekrarı** | Kopyala-yapıştır blokları ve tekrar yüzdesi. Veri tabloları ayrı ve *bilgi* önemde tutulur. | Bir kopyada düzeltilen hata öbür kopyada kalır. |
| **Ölü kod** | Hiç çağrılmayan fonksiyonlar, erişilemeyen kod, kullanılmayan değişkenler. | MISRA 2.1/2.2 ölü kod istemez. Ölü kod Flash harcar, test kapsamını şişirir ve ileride yanlışlıkla çağrılabilir. Kullanılmayan `#include` yalnız bilgidir, skora girmez. |
| **Kalite bulguları** | Kalite kategorisindeki bütün bulgular. | |

---

## 5. Mimari

| Gösterge / sekme | Ne gösterir | Neden var |
|---|---|---|
| **Modül, fonksiyon, global değişken sayısı** | Kod modelinin (libclang) büyüklüğü. | |
| **Döngüsel bağımlılık** | Birbirini doğrudan ya da dolaylı içeren modül zincirleri. | Döngüdeki modüller ayrı test edilemez ve ayrı değiştirilemez; katmanlı mimari bozulur. `block_on_cycles` ile kalite kapısına bağlanabilir. |
| **Maks. fan-in / fan-out** | Bir fonksiyonu çağıran (fan-in) ve bir fonksiyonun çağırdığı (fan-out) farklı fonksiyon sayısının en büyüğü. | Yüksek fan-out çok sorumluluk taşıyan fonksiyonu gösterir. Yüksek fan-in, değişikliğin çok yeri etkileyeceğini gösterir; o fonksiyon en iyi test edilmesi gereken yerdir. |
| **Modül bağımlılıkları** | Modül grafiği (döngüler vurgulu) ve kararlılık tablosu: Ca (gelen bağımlılık), Ce (giden bağımlılık), I = Ce / (Ca + Ce). | I'ya 0 yakınsa modül kararlıdır, çok modül ona dayanır, dikkatli değiştirilmelidir. 1'e yakınsa kararsızdır, kolay değişir. Kararlı modülün kararsız modüle bağımlı olması bir tasarım kokusudur. |
| **Çağrı grafiği** | Seçili fonksiyondan başlayıp seçilen derinliğe kadar çağrılar. | Bir hatanın hangi yoldan, örneğin hangi kesmeden, ulaşılabildiğini görmek için. Stack ve eşzamanlılık analizleri bu grafiğe dayanır. |
| **Global değişkenler** | Her global ve onu okuyan/yazan fonksiyonlar. | Kesme ile görev arasında paylaşılan globaller yarış hatalarının kaynağıdır. Çok yerden yazılan global, modül sınırının delindiğini gösterir. |
| **Mimari bulgular** | Döngü, özyineleme, yüksek fan-out, aşırı global kullanımı. | Özyineleme stack derinliğini statik olarak sınırsız yapar (MISRA 17.2). |

---

## 6. Bellek Analizi

Bu sayfa proje **derlendiyse** dolar. ELF, map ve `-fstack-usage` çıktıları derlemeden gelir. Derleme kapalıysa
yalnız FreeRTOS yapılandırması ve kaynak koddan çıkarılabilenler görünür.

| Gösterge / sekme | Nasıl hesaplanır | Neden var | Kötüyse |
|---|---|---|---|
| **RAM** | `.data + .bss` (ve diğer RAM bölümleri). Toplamı linker betiğinin `MEMORY` tanımından okur. | RAM taşması bağlama (link) hatası verir. %80'in üstü, çalışma zamanında stack ve heap için pay kalmadığını gösterir. | En büyük semboller sekmesinde büyük tamponları bulun. |
| **Flash** | `.text + .rodata + .data`'nın yükleme görüntüsü. | Güncellemeyle gelen yeni kodun sığıp sığmayacağını gösterir. Çift bölümlü bootloader'da her bölüm yarı boyuttadır. | Ölü kodu ve büyük sabit tabloları inceleyin; optimizasyon seviyesini kontrol edin. |
| **Bellek bölgeleri** | Linker'daki her bölge (RAM, CCMRAM, DTCM, Flash …) ayrı çubukla gösterilir. Dikey çizgi uyarı eşiğidir: RAM için %80, Flash için %85 (`thresholds.ram_warning_pct`, `flash_warning_pct`). | Toplam RAM boş görünse bile hızlı bir bölge (DTCM/CCM) dolmuş olabilir. | |
| **Modül başına RAM / Flash** | Map dosyasından nesne dosyası (modül) başına bayt. | Belleği kimin harcadığını gösterir. | |
| **En kötü fonksiyon yığını** | Çağrı grafiği boyunca en derin zincirin toplam stack'i: her fonksiyonun çerçevesi `-fstack-usage` ile ölçülür. İki kez hesaplanır: normal çalışma ve hata/assert işleyicileri dahil. | Cortex-M'de MMU yoktur; stack taşması sessizce komşu belleği ezer ve en zor bulunan hatalardandır. | Fonksiyon yığınları sekmesinde zinciri açın; büyük yerel dizileri `static` yapın. Özyineleme ya da işaretçiyle çağrı varsa değer alt sınırdır, bu da gösterilir. |
| **ISR yığın üst sınırı** | İki değer verilir: en derin tek kesme işleyicisi ve bütün işleyicilerin iç içe geçtiği varsayımıyla toplamları (üst sınır). Öncelik grupları hesaba katılmaz; aynı öncelikteki kesmeler birbirini kesmediği için gerçek değer bu ikisinin arasındadır. | Kesmeler ana stack'i (MSP) kullanır; görev stack'leri bunu taşımaz. | Başlangıç dosyasındaki ana stack boyutunu (`_Min_Stack_Size` vb.) üst sınırla karşılaştırın. |
| **Görev yığın durumu / FreeRTOS görevleri** | `xTaskCreate` çağrılarından görev başına ayrılan stack ile görevin giriş fonksiyonundan hesaplanan en kötü stack karşılaştırılır. Fark *marj*dır. Durum: yeterli, düşük marj ya da taşma. | Görev stack'i küçük ayrılırsa taşma başka bir görevin belleğini bozar. `configCHECK_FOR_STACK_OVERFLOW` kapalıysa hiç fark edilmez. | Stack'i en kötü durum + %20 pay olacak şekilde artırın; taşma kancasını açın. |
| **FreeRTOS heap** | `configTOTAL_HEAP_SIZE`, heap şeması (heap_1…5) ve kaynağı. | heap_1 serbest bırakmaz; heap_3 standart `malloc` kullanır ve iş parçacığı güvenliği port'a bağlıdır. Heap tükenirse görev ya da kuyruk oluşturma `NULL` döner. | |
| **FreeRTOSConfig.h özeti** | Sürüm, port, assert, taşma kancası, öncelik ayarları. | Güvenlik açısından kritik ayarların (configASSERT, stack overflow kontrolü, `configMAX_SYSCALL_INTERRUPT_PRIORITY`) açık olduğunu denetler. | |
| **Bölümler / En büyük semboller** | ELF bölümleri ve en büyük semboller. | | |

---

## 7. Güvenlik

| Gösterge / sekme | Ne gösterir | Neden var |
|---|---|---|
| **Güvenlik alt skoru, güvenlik bulgusu, kritik** | Güvenlik kategorisinin skoru ve sayıları. Ölçek en katı olandır (12). | Güvenlik hatasının bedeli en yüksek olandır. |
| **CWE dağılımı** | Bulguların birincil CWE sınıfı (ör. CWE-787 sınır dışı yazma). Tıklayınca filtreler. | CWE, güvenlik zayıflıklarının ortak dilidir; müşteri ve denetçi raporları CWE ile konuşur. |
| **Zafiyet türleri** | Tür bazında sayılar ve önem dağılımı. | |
| **Güvensiz fonksiyon kullanımı** | `gets`, `strcpy`, `sprintf`, `rand`, `atoi` … çağrıları ve önerilen alternatifleri (CERT C / MISRA 21.x yasaklı API listesi). | Bu fonksiyonlar uzunluk ya da hata denetimi yapmaz. |
| **Eşzamanlılık (paylaşılan değişken yarışı)** | Kesme ↔ görev ve görev ↔ görev arasında korumasız paylaşılan değişkenler. Her bağlamın erişim noktası, okuma/yazma ve hangi kilidin tutulduğu listelenir. Başlatma sırasında yazılıp sonra yalnız okunanlar ayrı tutulur. | Yarış hatası testte nadiren görülür, sahada rastgele kilitlenme ya da bozuk veri olarak çıkar. |
| **Gizli bilgiler** | Kodda yazılı parola, anahtar ve jetonlar, kural ve entropi değeriyle. gitleaks `--redact` ile çalışır: bulgu mesajında değer `REDACTED` olarak gizlenir. Kod parçası ise satırı olduğu gibi gösterir. Raporları paylaşmadan önce bunu dikkate alın. | Firmware'den çıkarılan bir anahtar bütün cihaz filosunu etkiler. Kalite kapısı varsayılan olarak gizli bilgide başarısız olur. |
| **Bağımlılık zafiyetleri** | SBOM'daki bileşen sürümlerinin bilinen CVE'leri. Port koşuluna göre *uygulanabilir* ya da *uygulanamaz* olarak ayrılır. | Kendi kodunuz temiz olsa bile eski bir FreeRTOS ya da mbedTLS sürümü bilinen bir açığı taşır. |
| **SBOM** | Üçüncü taraf bileşenler ve sürümleri (CycloneDX 1.5). | AB Siber Dayanıklılık Yasası ve IEC 62443 bileşen envanteri ister. |
| **Güvenli geliştirme süreci (IEC 62443-4-1 / 4-2)** | Otomatik kanıtı olan kontroller ve manuel inceleme gerektirenler. | Sürecin kanıtını tek yerde toplar. *Uyumluluk beyanı değildir.* |

---

## 8. Standartlar

| Gösterge | Ne gösterir |
|---|---|
| **Genel uyum skoru** | Seçili standartlardaki kontrollerin geçme oranlarının ortalaması. |
| **Geçen / başarısız kontrol, manuel inceleme bekleyen** | Kontrol sayıları. |
| **MISRA kural uyumu** | İhlal edilmeyen MISRA kurallarının oranı. Sapma kaydı olan ihlaller *sapma* sayılır. |
| **Standartlar ve kontroller** | Her standardın her kontrolü, kanıt metni ve ilgili bulgularıyla. |
| **MISRA C:2012 kural matrisi** | Her kural için kategori, ihlal sayısı, sapma ve durum. Kural numarası *Standart Kuralları* sayfasına götürür. |
| **Guideline Re-categorization Plan** | Projenin GRP'si; Advisory kuralların *Disapplied* yapılması gibi. |

Kontrol durumları ve neden var oldukları:

* **geçti / başarısız / uyarı.** Otomatik kontrol bir sonuca vardı.
* **değerlendirilmedi.** Kontrolün dayandığı analizör çalışmadı; örneğin araç kurulu değil ya da proje derlenmedi.
  Bu bir "geçti" değildir. Ayrımın nedeni, aracın çalışmamasının uyum gibi görünmesini engellemektir.
* **manuel.** Araçla denetlenemeyen kontroller; örneğin "gereksinimden teste izlenebilirlik var mı". Bunlar
  **İnceleme kaydet** ile kapatılır: sonuç, inceleyen, yorum ve kanıt bağlantısı girilir. Kayıt sonraki
  analizlerde de geçerlidir.
* **uygulanamaz.** Kontrol projeye uymuyor; gerekçesi kaydedilir.

> Bu sayfa bir **değerlendirme kanıtıdır**, sertifika ya da uygunluk beyanı değildir.

---

## 8a. Standart Kuralları

Sol menüdeki **Standart Kuralları** sayfası, projenin uyması gereken on standardın kural ve maddelerini tek yerde
toplar: her standart bir sekmedir (MISRA C, CERT C, CWE, ISO/IEC 12207, ISO/IEC 25010, EN 50716, EN 50126,
IEC 61508, AQAP-2210, IEC 62443). Bir bulgudaki MISRA, CERT C ya da CWE etiketine tıklanınca sayfa o madde seçili
olarak açılır. Standartlar → MISRA matrisindeki kural numaraları da buraya bağlıdır.

Standartlar iki türdür ve sayfa ikisini farklı gösterir:

* **Kod standartları (MISRA C, CERT C, CWE).** Madde madde kurallar ya da zayıflık türleridir; koddan denetlenir.
  Her maddede açıklama, neden var olduğu, sık görülenlerde kurala aykırı / uygun örnek kod, esqa'nın bu maddeyi
  denetleyip denetlemediği ve seçili analizdeki bulgular görünür. CWE'de MITRE'nin resmî adı ve *Top 25* işareti
  vardır.
* **Süreç standartları (diğer yedisi).** Kod kuralı değil; gereksinim, test, doğrulama, yapılandırma yönetimi,
  belgeleme gibi geliştirme sürecinden ne istendiğini anlatır. Her maddede *Ne istiyor?*, *Neden var?*,
  *Nasıl kanıtlanır?* (hangi belge ya da kayıt), otomatikleşme derecesi (otomatik / kısmen / elle kanıt) ve maddeyi
  karşılayan esqa kontrollerinin bu analizdeki durumu görünür. Manuel inceleme kaydı Standartlar sayfasından girilir.

| Bölüm | Ne gösterir |
|---|---|
| **Sekmeler** | Standart ve madde sayısı. Sekmenin altında standardın kısa tanımı ve sürümü. |
| **Liste (sol)** | Maddeler bölümlere göre. Arama numarada ve Türkçe metinde yapılır. Süzgeçler: *Açık bulgusu olanlar*, *Kararı olanlar*, *esqa'nın denetledikleri*, CWE'de *Top 25*, süreç standartlarında *Resmî belgeyle doğrulanacaklar*. Sağdaki renkli nokta maddenin bu analizdeki durumudur. |
| **Başlık** | Numara, tür / kategori (MISRA'da Zorunlu / Gerekli / Tavsiye ve GRP değişikliği; CERT'te Kural / Öneri), durum. *Resmî belgeyle doğrula* işareti, madde numarasının resmî belgeyle karşılaştırılması gerektiğini söyler. |
| **Proje kararı** (MISRA) | `esqa.yml` → `misra.notes` içindeki karar: kurala nasıl uyulduğu ya da sapmanın gerekçesi, onaylayan, tarih. Not yoksa eklemek için örnek YAML gösterilir. |
| **Durum / Açık ihlal / Karar verilen bulgu** | Maddenin seçili analizdeki sonucu. |
| **Bulgu bazında kararlar** | Bastırılmış ya da değerlendirilip kapatılmış her bulgu: konum, karar türü (sapma, bastırma, kabul edilen risk, yanlış pozitif …), gerekçe, kim ve ne zaman. Gerekçesi boş olanlar kırmızıyla gösterilir. |
| **Açık ihlaller / bulgular** | Maddeye ait aktif bulgular; tıklanınca bulgu ayrıntısı açılır. |
| **esqa'daki kontroller** (süreç) | Maddeyi karşılayan uyum kontrolleri, durumları, kanıt metni ve kayıtlı manuel inceleme. |

Bir mühendise uyumu anlatırken: önce *Kararı olanlar* süzgeciyle alınan kararlar tek tek gösterilir (her biri
gerekçeli ve onaylı mı?), ardından *Açık bulgusu olanlar* ile kalan açıklar konuşulur. Süreç standartlarında her
madde için *Nasıl kanıtlanır?* kısmındaki belge ve kayıtların projede bulunup bulunmadığı gösterilir. Not yazmak
ihlalleri kapatmaz; ayrıntılar `docs/03` §8.7'dedir.

> Açıklamalar esqa'nın kendi ifadesidir, standartların resmî metni değildir (CWE'deki MITRE adları hariç). Madde
> numaraları standardın adı geçen sürümüne göredir; uyum beyanında resmî belge esas alınır.

---

## 9. Bulgular ve bulgu ayrıntısı

### 9.1 Liste ve filtreler

Bütün araçlardan gelen, birleştirilmiş ve tekilleştirilmiş bulgular burada listelenir.

* **Filtreler:** önem, kategori, araç, tür, dosya, CWE, standart, baseline durumu (*yeni*, *mevcut*,
  *karşılaştırılmadı*) ve triage durumu. Filtreler adres çubuğunda saklanır; filtrelenmiş liste bağlantı olarak
  paylaşılabilir.
* **Baseline durumu.** *Yeni*, karşılaştırma tabanında olmayan bulgudur; kalite kapısı yalnız bunlara bakar.
  *Karşılaştırılmadı*, yalnız bu analizde çalışan bir analizörün bulgusudur; yeni sayılmaz, çünkü öncesi
  bilinmiyor.

### 9.2 Ayrıntı paneli

Satıra tıklayınca açılır.

| Bölüm | İçerik ve neden |
|---|---|
| **Kod parçası** | Bulgunun satırı ve çevresi. |
| **Kanıt: Neden önemli** | Hatanın gömülü sistemdeki sonucu (§12'deki metin). |
| **Kanıt: Nasıl bulundu** | Aracın yöntemi: derleyici uyarısı, yol duyarlı analiz, değer akışı, desen ya da esqa'nın çağrı grafiği analizleri. |
| **Kanıt: Güven gerekçesi** | Kaç bağımsız aracın aynı hatayı bulduğu, hata yolunun kaç adım olduğu, sezgisel olup olmadığı. |
| **Kanıt: Kendiniz doğrulayın** | Bulguyu üreten aracın komutu, kopyala düğmesiyle. Proje kökünde çalıştırınca araç aynı dosya:satırda aynı hatayı verir. Neden var: bir mühendis "bu araç yanılıyor" dediğinde esqa'ya güvenmesi gerekmez, aracın kendisini çalıştırıp görebilir ([07](07-sunum-rehberi.md)). |
| **Yürütme yolu / ilgili konumlar** | Hatanın oluştuğu yol: "x NULL olabilir" → "x kullanılıyor", ya da bir yarışta her bağlamın erişimi. |
| **Öneri** | Ne yapılmalı (§12). |
| **Yapay zekâ ile düzelt** | Bu bilgisayardaki dil modelinin (Ollama) önerdiği düzeltme, fark olarak. **Doğrula** projenin bir kopyasında derleyip analizi yeniden çalıştırır: derleniyor mu, bulgu gitti mi, yeni bulgu var mı. Üçü de geçerse **Dosyaya yaz** etkinleşir. Neden doğrulama var: küçük modeller sık hata yapar; derlenmeyen ya da başka bir kural ihlali getiren öneri dosyaya hiç yazılamaz. Kurulum ve sınırlar: [03 §8.8](03-kullanim-kilavuzu.md). |
| **Ayrıca raporlayan** | Aynı hatayı bulan diğer araçlar ve özgün mesajları. |
| **Triage** | Bulgunun durumu: *Açık*, *Onaylandı*, *Yanlış pozitif*, *Kabul edilen risk*, *Düzeltilmeyecek*, *Düzeltildi*. Yanlış pozitif, kabul edilen risk ve düzeltilmeyecek için **gerekçe zorunludur**. Bu üç durumdaki bulgular skora ve kalite kapısına girmez ama raporlarda gerekçesiyle görünür. Her değişiklik kim, ne zaman, eski ve yeni durum ve yorumla denetim izine yazılır. Karar bulgunun parmak izine bağlıdır: kod satırı kaysa da sonraki analizlerde geçerli kalır. |

Neden gerekçe zorunlu: gerekçesiz kapatılan bir uyarı, denetimde "uyarıyı görmezden geldiler" diye okunur.
Gerekçeli bir kayıt ise bilinçli bir mühendislik kararını belgeler.

---

## 10. Kaynak Kod, Geçmiş, Raporlar, Ayarlar

### 10.1 Kaynak Kod

Dosya ağacı her dosyanın bulgu sayısıyla gösterilir. Dosyayı açınca bulgular ilgili satırın altında araç ve kural
kimliğiyle görünür. Neden var: bir dosyanın bütününe bakmak, tek tek bulgulara bakmaktan çok daha hızlı bağlam
verir.

### 10.2 Geçmiş ve karşılaştırma

* Her analizin commit, dal, tetikleyici (elle, CI, webhook), skor ve kapı sonucu listelenir.
* İki analiz seçilince **yeni** ve **düzeltilen** bulgular ile metrik farkları gösterilir: skor, bulgu sayıları,
  RAM/Flash, en kötü stack. Bellek farkları birimiyle yazılır (ör. `▼ −16 B`); Genel Bakış'taki RAM ve Flash
  kartlarındaki fark da bayt cinsindendir.
* Neden var: "bu sürümde ne bozuldu?" sorusunun cevabı budur. Bir birleştirme isteğinin etkisi tek tıkla görülür.

### 10.3 Raporlar

| Biçim | Ne için |
|---|---|
| PDF / HTML | Yönetim ve denetim raporu: özet, skor açıklaması, standartlar, MISRA matrisi, bellek, mimari, güvenlik, SBOM, bulgular. |
| JSON | Tam sonuç; arşiv ya da başka bir analizin baseline'ı. |
| SARIF 2.1.0 | GitHub code scanning, GitLab, IDE eklentileri. |
| GitLab Code Quality | Birleştirme isteğinin fark görünümünde bulgular. |
| JUnit XML | CI'nin test sekmesinde kapı koşulları. |
| CycloneDX | SBOM ve zafiyetler (VEX durumuyla). |
| CSV | Tablo işlemci. |
| Markdown | PR/MR yorumu. |

Sayfadaki CI şablonları (GitHub Actions, GitLab CI, git hook, webhook) her commit'i otomatik analiz ettirir
([05](05-ci-cd-entegrasyonu.md)).

### 10.4 Ayarlar

* **Proje:** ad, açıklama, depo adresi, varsayılan dal. Webhook adresi git sunucusuna eklenince her push bir analiz
  başlatır.
* **Analiz yapılandırması (`esqa.yml`):** düzenleyici. Klonlanmış depoda git'te izlenen bir `esqa.yml`
  düzenlenemez; değişikliğin depoya commit edilmesi gerekir. Aksi hâlde bir sonraki `fetch` değişikliği siler.
* **Analiz araçları:** sunucuda bulunan harici araçlar ve sürümleri. "Bulunamadı" olan aracın analizörü çalışmaz;
  ona bağlı standart kontrolleri *değerlendirilmedi* olur.
* **Tehlikeli bölge:** projeyi ve bütün analizlerini silme.

---

## 11. Analizörler: ne yapar, neden çalışır

İlerleme panelinde bir analizörün üzerine gelince görünen metinler budur. Kaynakları
`frontend/src/lib/analyzers.ts`'dir. Teknik seçenekler [03 §4](03-kullanim-kilavuzu.md#4-analizörler)'tedir.

| Analizör | Ne yapar | Neden çalışır |
|---|---|---|
| Derleme (`build`) | `build.command` ile projeyi derler; ELF ve map üretir. | RAM/Flash ve stack yalnız derlenmiş çıktıdan doğru ölçülür. |
| Bileşen envanteri (`sbom`) | Üçüncü taraf kütüphaneleri ve sürümlerini bulur, CycloneDX SBOM üretir. | Hangi kodun sizin, hangisinin satıcının olduğunu ayırır; CVE taraması buna dayanır. |
| Karmaşıklık (`complexity`) | Fonksiyon başına CCN, bilişsel karmaşıklık, derinlik, uzunluk, parametre sayısı. | Karmaşık fonksiyonda hata olasılığı artar; test etmek zorlaşır. |
| Kod tekrarı (`duplication`) | Kopyala-yapıştır blokları, ad değiştirilmiş olanlar dahil. | Bir kopyada düzeltilen hata öbüründe kalır. |
| GCC (`gcc`, `gcc_analyzer`) | Projenin bayraklarıyla geniş uyarı setiyle derler; `-fanalyzer` hata yollarını izler. | Derleyici kodu en doğru anlayan araçtır. |
| clang-tidy (`clang_tidy`) | Sembolik yürütme, bugprone ve CERT C denetimleri. | Başlatılmamış değişken, sınır aşımı ve tanımsız davranışı hata yoluyla gösterir. |
| Cppcheck + MISRA (`cppcheck`, `misra`) | Veri akışı denetimi ve MISRA C:2012 kuralları. | Farklı bir yöntemle ikinci görüş verir; MISRA sektör standardıdır. |
| Semgrep (`semgrep`) | Doğrulanmayan protokol alanları, biçim dizgisi, zayıf kripto. | Dış veri (UART, CAN, telsiz) denetlenmeden kullanılırsa uzaktan saldırı kapısı olur. |
| Güvensiz C fonksiyonları (`insecure_api`) | `gets`, `strcpy`, `sprintf`, `rand`, `atoi`, `system` … | Uzunluk ve hata denetimi yapmayan fonksiyonlar taşmanın ana kaynağıdır. |
| Gizli bilgiler (`gitleaks`) | Kodda yazılı parola, anahtar, jeton. | Bir anahtar bütün filoyu tehlikeye atar. |
| Bilinen açık taraması (`dependency_vulns`) | SBOM sürümlerini çevrim dışı CVE veritabanıyla karşılaştırır. | Eski bir kütüphane sürümü bilinen açığı taşır. |
| Mimari (`architecture`) | Çağrı grafiği, modül bağımlılığı, döngü, özyineleme, kullanılmayan fonksiyon, globaller. | Döngü ve özyineleme stack'i öngörülemez yapar; ölü kod Flash ve test yükü getirir. |
| Eşzamanlılık (`concurrency`) | ISR ve görevler arasında korumasız veri, eksik `volatile`, ISR'den güvensiz API. | Yarış hataları testte görülmez, sahada cihazı kilitler. |
| FreeRTOS (`freertos`) | Görev stack boyutlarını en kötü durumla karşılaştırır; çekirdek ayarlarını ve heap'i denetler. | Küçük görev stack'i komşu belleği sessizce ezer. |
| RAM / Flash (`memory`) | ELF ve map'ten bölge, bölüm, modül ve sembol kullanımı. | Sınırı bilmeden yeni özellik eklenemez. |
| Statik stack (`stack`) | Fonksiyon çerçeveleri ve en kötü çağrı zinciri. | Stack taşması en sık ve en zor bulunan gömülü çökme nedenidir. |
| Harici SARIF (`sarif_import`) | CodeQL ve benzeri araçların sonuçlarını birleştirir. | Kurumdaki diğer araçların sonuçları aynı triage ve kapı kurallarıyla izlenir. |

Birden fazla aracın aynı türde hata araması (ör. GCC, clang ve cppcheck'in üçü de NULL erişimi arar) bilinçli bir
tercihtir. Her aracın yöntemi farklıdır ve birinin kaçırdığını öbürü bulur. Aynı hatayı bulduklarında bulgu tek
olur ve güveni yükselir.

---

## 12. Kontrol kataloğu: her bulgu türü neden var

Her bulgunun bir **türü** vardır (Bulgular sayfasındaki "Tür" filtresi). Aşağıdaki "Neden önemli" ve "Ne
yapılmalı" metinleri, bulgu ayrıntı panelinde ve raporlarda gösterilen metinlerin aynısıdır. Tablo koddaki bilgi
tabanından üretilir (`python -m esqa.doccatalog`); test paketi tablonun güncel olduğunu denetler.

Bir türün altında birden fazla kural olabilir. Örneğin *Tampon taşması* türü GCC `-Wstringop-overflow`, clang
`security.ArrayBound`, cppcheck `bufferAccessOutOfBounds` ve Semgrep kurallarından gelebilir. Kuralın kendi kimliği ve
aracın özgün mesajı ayrıntı panelinde yazılıdır.

<!-- kontrol-katalogu:başla -->

#### Güvenlik

| Bulgu türü | Neden önemli | Ne yapılmalı |
|---|---|---|
| **Tampon taşması** (`buffer-overflow`) | Tamponun sonundan sonraki belleğe yazılır; komşu değişkenler, dönüş adresi veya donanım kayıtları bozulur. Gömülü sistemde sessiz veri bozulması ya da HardFault olarak görülür; dış veriyle tetiklenebiliyorsa güvenlik açığıdır. | Hedef tamponun boyutunu kontrol edin; strcpy/sprintf yerine boyut sınırlı (strncpy+sonlandırma, snprintf) fonksiyonlar kullanın ve kopyalanan uzunluğu doğrulayın. |
| **Sarkan işaretçi** (`dangling-pointer`) | Fonksiyon dönünce yerel değişkenin stack alanı yeniden kullanılır; dışarı verilen adres artık başka verinin üzerindedir. | Otomatik (stack) değişkenlerin adresini fonksiyon dışına döndürmeyin; static/çağıran tarafından sağlanan tampon kullanın. |
| **Çift serbest bırakma** (`double-free`) | Aynı bloğu iki kez serbest bırakmak heap yönetim yapılarını bozar; sonraki ayırmalar çakışan bellek döndürür. | Belleği yalnızca bir kez serbest bırakın; free() sonrasında pointer'ı NULL'a atayın. |
| **Biçim dizgisi zafiyeti** (`format-string`) | Biçim dizgesi dışarıdan gelirse %n/%s ile bellek okunur veya yazılır. | Biçim dizgesi olarak asla dış kaynaklı veri kullanmayın: printf("%s", msg). |
| **Gömülü kimlik bilgisi** (`hardcoded-credential`) | Kaynak koddaki parola tüm cihazlarda aynıdır ve ikili dosyadan okunabilir. | Parola/anahtarları kaynak koddan kaldırın; cihaz bazlı provisioning ve güvenli depolama kullanın. |
| **Güvensiz fonksiyon** (`insecure-api`) | Fonksiyon hedef tamponun boyutunu bilmez; girdi uzunsa taşma kaçınılmazdır. | Güvensiz fonksiyonu güvenli alternatifiyle değiştirin (ör. strcpy→strlcpy/strncpy+sonlandırma, sprintf→snprintf, gets→fgets). |
| **Tamsayı taşması** (`integer-overflow`) | İşaretli taşma tanımsız davranıştır; işaretsizde değer sarar. Uzunluk/indeks hesaplarında taşma, sonraki bir sınır kontrolünü etkisiz bırakabilir. | İşlemi daha geniş bir tipte yapın veya işlemden önce taşma kontrolü ekleyin (ör. a > MAX / b). Sabit ifadelerin tip sınırlarını aşmadığından emin olun. |
| **Uyumsuz ayırma/serbest bırakma** (`mismatched-dealloc`) | Belleği ayıran ile serbest bırakan API farklı; farklı heap'ler/yönetim yapıları karışır. | Belleği ayıran API'nin eşi ile serbest bırakın (malloc/free, pvPortMalloc/vPortFree). |
| **Eksik volatile** (`missing-volatile`) | Kesmede yazılan değişken volatile değilse derleyici görevdeki okumayı döngü dışına alabilir; görev değişikliği hiç görmez. | ISR ile paylaşılan değişkenleri 'volatile' olarak tanımlayın ve çok baytlı erişimleri kritik bölgeyle koruyun. |
| **NULL işaretçi erişimi** (`null-dereference`) | NULL işaretçi üzerinden erişim Cortex-M'de 0 adresine (çoğunlukla vektör tablosu/flash) erişimdir: yazma HardFault verir, okuma yanlış veri döndürür. | Pointer'ı kullanmadan önce NULL kontrolü yapın; NULL döndürebilen fonksiyonların dönüşünü daima kontrol edin. |
| **Sınır dışı erişim** (`out-of-bounds`) | Dizi sınırı dışında okuma/yazma C'de tanımsız davranıştır: başka bir değişken okunur ya da bozulur, derleyici o yolu varsayımlarla eniyileyebilir. | Dizi indeksinin 0..N-1 aralığında olduğunu garanti edin; döngü koşullarında '<=' yerine '<' kullanın ve dış kaynaklı indeksleri doğrulayın. |
| **Yarış durumu** (`race-condition`) | İki yürütme bağlamı (görev/kesme) aynı veriye korumasız erişiyor; okuma-değiştirme-yazma arasında bağlam değişirse güncelleme kaybolur veya tutarsız veri okunur. | Paylaşılan veriye erişimi kritik bölge (taskENTER_CRITICAL / mutex) ile koruyun veya atomik işlemler kullanın. |
| **secret** (`secret`) | Kaynak koddaki anahtar, depoya ve ikili dosyaya erişen herkese açıktır. | Gizli bilgileri kaynak koddan kaldırın; güvenli depolama (OTP, secure element, provisioning) kullanın ve sızan anahtarları iptal edin. |
| **İşaretçi üzerinde sizeof** (`sizeof-pointer`) | sizeof(işaretçi) tamponun değil işaretçinin boyutunu (4/8 bayt) verir; kopyalama/temizleme eksik kalır. | sizeof(*ptr) veya sizeof(tip) kullanın; sizeof(ptr) pointer boyutunu verir. |
| **Zamanlama saldırısı** (`timing-attack`) | Erken çıkan karşılaştırma, eşleşen bayt sayısını süre farkıyla sızdırır. | Gizli verileri sabit zamanlı karşılaştırma fonksiyonu ile karşılaştırın. |
| **Doğrulanmamış girdi** (`unchecked-input`) | Dışarıdan (UART/CAN/ağ) gelen uzunluk veya indeks doğrulanmadan kullanılıyor; saldırgan veya bozuk paket sınır dışı erişim yaptırır. | Dış kaynaklı (UART/CAN/ağ) uzunluk ve indeks alanlarını kullanmadan önce sınır kontrolünden geçirin (MISRA Dir 4.14). |
| **Sonlandırılmamış dizgi** (`unterminated-string`) | strncpy kaynak uzunsa '\0' yazmaz; sonraki dizgi işlemleri tamponun dışına okur. | strncpy sonrası hedefi açıkça '\0' ile sonlandırın veya boyut-1 sınırı kullanın. |
| **Serbest bırakılmış bellek kullanımı** (`use-after-free`) | Serbest bırakılmış bellek başka bir ayırmaya verilmiş olabilir; erişim o veriyi bozar. | free() sonrasında pointer'ı NULL yapın ve serbest bırakılmış belleğe erişmeyin. |
| **Zafiyetli bağımlılık** (`vulnerable-dependency`) | Kullanılan bileşen sürümünde yayımlanmış bir güvenlik açığı (CVE) var. | Bağımlılığı zafiyetin giderildiği sürüme güncelleyin; güncellenemiyorsa etkiyi analiz edip telafi edici kontroller uygulayın. |
| **Zayıf rastgele sayı** (`weak-random`) | rand() tahmin edilebilir dizi üretir; anahtar, nonce veya oturum kimliği için kullanılamaz. | Güvenlik amaçlı rastgele sayılar için donanım TRNG veya kriptografik DRBG kullanın. |

#### Bellek

| Bulgu türü | Neden önemli | Ne yapılmalı |
|---|---|---|
| **Aşırı yığın kullanımı** (`excessive-stack`) | Büyük stack çerçevesi görev stack'ini taşırabilir; taşma komşu belleği sessizce bozar. | Büyük yerel dizileri static/global tampona taşıyın veya boyutunu küçültün. |
| **heap** (`heap`) | Heap boyutu ayırmalara yetmezse ayırma başarısız olur. | – |
| **memory budget** (`memory-budget`) | Bellek bölgesi bütçesi aşılmış ya da sınıra yakın; yeni özellik veya heap büyümesi için yer kalmaz. | Bellek kullanımını azaltın (büyük tamponlar, heap boyutu) veya bölge bütçesini gözden geçirin. |
| **Özyineleme** (`recursion`) | Özyinelemenin derinliği statik olarak sınırlandırılamaz; en kötü durumda stack taşar (MISRA C 17.2). | Özyinelemeyi iteratif çözümle değiştirin (MISRA C 17.2); stack tüketimi statik olarak sınırlandırılamaz. |
| **stack usage** (`stack-usage`) | Büyük stack çerçevesi görev stack'ini taşırabilir; taşma komşu belleği sessizce bozar. | Büyük yerel dizileri static/global tampona taşıyın veya boyutunu küçültün. |
| **Görev yığını taşması** (`task-stack-overflow`) | Görevin en derin çağrı zinciri ayrılan stack'ten büyük; taşma TCB'yi veya komşu görevin belleğini bozar. | Görev stack boyutunu en kötü durum çağrı zinciri + %20 pay olacak şekilde artırın veya stack tüketimini azaltın; configCHECK_FOR_STACK_OVERFLOW=2 kullanın. |
| **Değişken uzunluklu dizi** (`vla`) | Değişken uzunluklu dizinin boyutu çalışma anında belirlenir; stack tüketimi önceden hesaplanamaz. | Değişken uzunluklu dizi (VLA) yerine sabit boyutlu tampon kullanın ve uzunluğu doğrulayın (MISRA C 18.8). |

#### Mimari

| Bulgu türü | Neden önemli | Ne yapılmalı |
|---|---|---|
| **Döngüsel bağımlılık** (`circular-dependency`) | Döngüsel bağımlılık modüllerin ayrı test edilmesini ve değiştirilmesini engeller. | Modüller arasındaki döngüyü ortak arayüz/başlık dosyası ile veya bağımlılığı tersine çevirerek (callback, olay) kırın. |
| **Yüksek bağlaşım** (`coupling`) | Yüksek bağımlılık bir değişikliğin çok sayıda modülü etkilemesine yol açar. | Modül bağımlılıklarını azaltın; katmanlı mimari ve net arayüzler kullanın. |
| **Yüksek fan-out** (`fan-out`) | Çok sayıda farklı fonksiyon çağıran fonksiyon fazla sorumluluk taşır ve test edilmesi zordur. | Fonksiyonun çok fazla farklı fonksiyon çağırması sorumluluk fazlalığına işaret eder; ayrıştırın. |
| **Global değişken kullanımı** (`global-variable`) | Birden çok modülün yazdığı global değişkenin değerini kimin değiştirdiğini izlemek zorlaşır; eşzamanlı erişimde yarış oluşur. | Global değişken yerine modül içi static değişken ve erişim fonksiyonları (getter/setter) kullanın. |

#### Kod kalitesi ve standartlar

| Bulgu türü | Neden önemli | Ne yapılmalı |
|---|---|---|
| **Her zaman yanlış koşul** (`always-false`) | Her zaman aynı sonucu veren koşul, yazanın kastettiği kontrolün yapılmadığını gösterir. | Koşulu gözden geçirin; her zaman doğru/yanlış olan ifadeler genellikle mantık hatasına işaret eder. |
| **Koşulda atama** (`assignment-in-condition`) | Koşulda '=' çoğu zaman '==' yerine yazılmıştır; koşul her zaman doğru/yanlış olur. | Koşulda '==' kullanın; atama gerekiyorsa koşuldan ayırın (MISRA C 13.4). |
| **Derleyici uyarısı** (`compiler-warning`) | Derleyici uyarıları çoğunlukla tanımsız davranışa veya mantık hatasına işaret eder. | Derleyici uyarısını giderin; uyarılar genellikle tanımsız davranış veya mantık hatasına işaret eder. |
| **Yüksek karmaşıklık** (`complexity`) | Karmaşıklık arttıkça test edilmesi gereken yol sayısı katlanır; DO-178C/EN 50128 gibi standartlar sınır koyar. | Fonksiyonu daha küçük, tek sorumluluklu alt fonksiyonlara bölün; durum makineleri için tablo tabanlı yaklaşım kullanın. |
| **Ölü kod** (`dead-code`) | Erişilemeyen kod çoğu zaman yanlış koşul veya eksik dalın belirtisidir; MISRA C 2.1 bunu yasaklar. | Erişilemeyen kodu kaldırın veya mantık hatasını düzeltin (MISRA C 2.1/2.2). |
| **Sıfıra bölme** (`division-by-zero`) | Sıfıra bölme Cortex-M'de (DIV_0_TRP açıksa) UsageFault, değilse 0 sonucu verir; ikisi de beklenmeyen davranıştır. | Bölmeden önce bölenin sıfır olmadığını kontrol edin. |
| **Kod tekrarı** (`duplication`) | Kopyalanan kodda bir hata düzeltilince diğer kopyalar unutulur. | Tekrarlanan kodu ortak bir fonksiyona taşıyın (DRY); bakım maliyetini ve hata yayılımını azaltır. |
| **case düşmesi** (`fallthrough`) | break'siz case bir sonraki dalın kodunu da çalıştırır; bilinçli değilse mantık hatasıdır. | Her case bloğunu break ile sonlandırın; bilinçli geçişleri açıkça belgeleyin (MISRA C 16.3). |
| **Tamsayı dönüşümü** (`integer-conversion`) | Daraltan dönüşüm değerin üst bitlerini atar veya işaretini değiştirir; sensör, sayaç ve uzunluk değerleri sessizce yanlışlanır. | Daraltan dönüşümleri açık cast ile ve değer aralığı kontrolüyle yapın; MISRA C 10.x essential type kurallarına uyun. |
| **isr unsafe call** (`isr-unsafe-call`) | Kesme içinden ISR-güvenli olmayan RTOS API'si çağrılırsa çekirdek veri yapıları bozulur veya sistem kilitlenir. | – |
| **Bellek sızıntısı** (`memory-leak`) | Ayrılan bellek hiçbir yolda serbest bırakılmıyor; uzun çalışan cihazda heap tükenir ve ayırma başarısız olur. | Tüm çıkış yollarında ayrılan kaynakları serbest bırakın; gömülü sistemlerde dinamik bellek yerine statik havuz tercih edin. |
| **MISRA ihlali** (`misra`) | MISRA C:2012 kuralı, tanımsız/belirsiz davranışa veya hataya açık bir yapıya karşı koyulmuştur; güvenlik kritik projelerde uyum veya kayıtlı sapma istenir. | MISRA C:2012 kuralına uygun olacak şekilde kodu düzenleyin veya resmi bir sapma (deviation) kaydı oluşturun. |
| **performance** (`performance`) | Gereksiz işlem gömülü sistemde zaman bütçesini tüketir. | Gereksiz kopyalama/hesaplamayı kaldırın. |
| **portability** (`portability`) | Davranış derleyiciye/hedef işlemciye göre değişir. | Platforma bağımlı davranışları kaldırın veya belgeleyin. |
| **Kaydırma taşması** (`shift-overflow`) | Tip genişliğine eşit veya büyük kaydırma tanımsız davranıştır; Cortex-M ve derleyici farklı sonuç verir. | Kaydırma miktarının tip genişliğinden küçük olduğunu garanti edin (MISRA C 12.2). |
| **İşaretli/işaretsiz karşılaştırma** (`sign-compare`) | İşaretli ile işaretsiz karşılaştırmada negatif değer çok büyük bir sayıya dönüşür; koşul beklenenin tersi sonuç verir. | Karşılaştırılan operandları aynı işaretli tipe dönüştürün; negatif değer olasılığını ayrıca kontrol edin. |
| **Stil / okunabilirlik** (`style`) | Kodlama standardı tutarlılığı okunabilirliği ve gözden geçirmeyi kolaylaştırır. | Kodlama standardına uygun hale getirin. |
| **unchecked return** (`unchecked-return`) | Hata döndürebilen fonksiyonun sonucu kontrol edilmiyor; hata durumunda program yanlış veriyle devam eder. | Fonksiyon dönüş değerini kontrol edin veya bilinçli olarak (void) ile yok sayın (MISRA C 17.7). |
| **İlklendirilmemiş değişken** (`uninitialized`) | Başlatılmamış yerel değişken o anda stack'te kalan rastgele değeri taşır; sonuç her çalıştırmada değişebilir, hata testte görünmeyip sahada çıkar. | Değişkeni tanımlandığı yerde başlatın veya tüm kod yollarında atama yapıldığından emin olun (MISRA C 9.1). |
| **Kullanılmayan fonksiyon** (`unused-function`) | Hiç çağrılmayan fonksiyon bakımı ve kod boyutunu artırır; bazen bağlanması unutulmuş bir işlevdir. | Kullanılmayan fonksiyonu kaldırın veya kullanım amacını belgeleyin. |
| **Kullanılmayan parametre** (`unused-parameter`) | Kullanılmayan parametre arayüzün beklenen veriyi işlemediğini gösterebilir. | Parametre kullanılmıyorsa (void)param ile açıkça belirtin veya arayüzü sadeleştirin. |
| **Kullanılmayan değişken** (`unused-variable`) | Kullanılmayan değişken eksik bir işlemin ya da yeniden düzenleme artığının izidir. | Kullanılmayan değişkeni kaldırın. |

<!-- kontrol-katalogu:bitir -->
