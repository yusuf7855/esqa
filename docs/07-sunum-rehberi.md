# 07 – Sunum ve doğrulama rehberi

Bu belge esqa'yı bir mühendis ekibine göstermek için yazılmıştır: her sayfada ne gösterileceği, bir bulgunun
neden raporlandığının ve gerçekten doğru olduğunun nasıl kanıtlanacağı, "bu yanlış alarm" itirazına nasıl cevap
verileceği. Örnekler `samples/demo-firmware` (kasıtlı hatalı STM32F767 + FreeRTOS projesi) üzerindendir; aynı adımlar
her projede geçerlidir.

## 1. Hazırlık (5 dakika)

```bash
cd esqa && source .venv/bin/activate
mkdir -p projects && cp -r samples/demo-firmware projects/
ESQA_ALLOWED_ROOTS=$PWD/projects esqa serve --host 127.0.0.1     # http://127.0.0.1:8000
```

Arayüzde **Projeler → Proje ekle**: yol olarak `projects/demo-firmware`'in tam yolunu verin, **Analiz et**'e basın
(örnek proje yaklaşık 1 dakikada biter). Sunumdan önce bir kez çalıştırın; ikinci analiz "Geçmiş" sayfasını ve
önceki analize göre farkları doldurur.

Sunumda ayrıca bir terminal açık tutun: bulguların kanıtı için araç komutları orada çalıştırılır (bkz. §3).

## 2. Sayfa sayfa gösterim

Her sayfa için: ne gösterilir, ne söylenir, nasıl sorgulanabilir.

**Genel Bakış.** Kalite skoru ve harf notu, önem dağılımı, RAM/Flash göstergeleri, standart durumu, kalite kapısı.
Söylenecek: skor bulguların önem ve güvenine göre ağırlıklı bir ölçüdür (formül `docs/03` §9); kapı, CI'da birleştirmeyi
durduran kurallardır (§10). Örnek projede kapı bilinçli olarak *başarısız* olur. Bir KPI kartına tıklamak ilgili
bulgu listesini açar.

**Kod Kalitesi.** MISRA C:2012 kuralları (kural bazında sayı), GCC uyarıları, clang-tidy denetimleri; karmaşıklık,
kod tekrarı, ölü kod sekmeleri. Gösterilecek: `protocol_state_machine` (CCN 32, D30); `sensor.c` içindeki kopya fonksiyonlar `sensor_filter_channel_a/b`
(D31); hiç çağrılmayan `config_debug_dump` (D17).

**Mimari.** Modül bağımlılık grafiği: `control ↔ motor` döngüsü kırmızı görünür (D18). Çağrı grafiğinde bir
fonksiyon seçilip derinlik artırılabilir. Global değişkenler tablosu hangi fonksiyonun hangi globali okuyup yazdığını
gösterir; eşzamanlılık bulgularının dayanağı budur.

**Bellek.** Bölgeler (FLASH, RAM, DTCM …) gerçek ELF ve map dosyasından okunur; sayılar `arm-none-eabi-size` ile
karşılaştırılabilir (§3.4). FreeRTOS görevleri tablosunda `logger` görevi kırmızıdır: 512 bayt ayrılmış, en kötü
durum 4352 bayt (D46). Fonksiyon stack tablosunda `logger_flush` 4128 bayt (D19).

**Güvenlik.** CWE dağılımı, güvensiz fonksiyonlar (`strcpy`, `sprintf`), protokol girdi doğrulama, eşzamanlılık,
bağımlılık açıkları (FreeRTOS 10.4.1 → CVE-2021-31571 vb.), SBOM, gizli bilgiler (`crypto_util.c`'deki sabit
anahtar ve parola).

**Standartlar.** MISRA C, CERT C, CWE, IEC 62443, ISO 26262 / EN 50128 / DO-178C kontrol listeleri. Söylenecek:
otomatik sonuç uyumluluğu *kanıtlamaz*; "manuel" işaretli maddeler insan incelemesi ister ve form buradan doldurulur.

**Bulgular.** Tüm bulgular, filtreler (önem, araç, tür, dosya, CWE, standart, triage). Bir satıra tıklayınca açılan
panel sunumun merkezidir (§3).

**Kaynak Kod.** Dosya ağacı ve satır içi bulgular. Bir bulgunun yürütme yolundaki her adım buradan açılır.

**Geçmiş.** Analiz listesi, skor eğilimi, iki analizin karşılaştırması (yeni / düzeltilen bulgular). Gösterim için:
bir hatayı düzeltip (ör. `comm.c:46`'da `strcpy` → `strncpy` + sonlandırma) yeniden analiz edin; bulgu "düzeltildi"
listesine geçer.

**Raporlar.** PDF/HTML/SARIF/JUnit/CycloneDX/CSV/Markdown indirme ve CI şablonları.

**Ayarlar.** `esqa.yml` düzenleyici, kurulu araçlar ve sürümleri, API anahtarı, webhook.

## 3. Bir bulguyu kanıtlamak

### 3.1 Panelin "Kanıt" bölümü

Bulgu panelinde sırasıyla:

1. **Neden önemli**: hatanın gömülü sistemde ne yaptığı.
2. **Nasıl bulundu**: aracın yöntemi. Derleyici uyarısı, yol duyarlı sembolik yürütme (GCC `-fanalyzer`, Clang Static
   Analyzer), değer akışı (cppcheck), desen eşleşmesi (Semgrep), ya da esqa'nın kendi çağrı grafiği analizi.
3. **Güven gerekçesi**: kaç bağımsız aracın aynı satırda aynı hatayı bulduğu, aracın gösterdiği yolun kaç adım olduğu.
4. **Kendiniz doğrulayın**: bulguyu üreten aracın komutu. Kopyala düğmesiyle alınır, proje kökünde çalıştırılır.
   Aynı hatayı bulan ikinci araçların komutları da listelenir.
5. **Aracın özgün mesajı**: esqa'nın değiştirmediği araç çıktısı.

Mühendise söylenecek cümle: *"Bu bulgu esqa'nın yorumu değil; GCC/cppcheck/clang'ın kendi çıktısı. İşte komut,
kendi makinenizde çalıştırın."*

### 3.2 Örnek: D01 – `strcpy` ile stack taşması (`App/Src/comm.c:46`)

```c
void comm_set_device_name(const char *name)
{
    char buf[16];
    strcpy(buf, name);          /* satır 46 */
```

* Çağıran (`comm_task`) `"WAYSIDE-UNIT-ANKARA-01"` (22 karakter + `\0`) geçiriyor; 16 baytlık `buf` taşar.
* Dört araç bulur: GCC `-fanalyzer` (`-Wanalyzer-out-of-bounds`), cppcheck (`bufferAccessOutOfBounds`),
  clang-tidy (`insecureAPI.strcpy`), esqa güvensiz API taraması. Panelde güven *Yüksek*, gerekçesi bu dört aracın
  uyuşması.
* Kanıt: paneldeki GCC komutu çalıştırılınca çıktıda `App/Src/comm.c:46 ... [-Wanalyzer-out-of-bounds]` ve taşan
  bayt sayısı görünür; cppcheck komutu aynı satırda `bufferAccessOutOfBounds` verir.

### 3.3 Örnek: D08 – NULL işaretçi çağrısı (`App/Src/config_store.c:61`)

```c
const cmd_entry_t *entry = find_command(id);   /* bulunamazsa NULL döner */
entry->fn();                                   /* satır 61 */
```

"Yürütme yolu" listesi GCC'nin bulduğu yoldur: `config_run_command` girişi (57) → `find_command` içine (59) →
döngü koşulu (47, 49) → döngü bitince `return NULL` → 61'de NULL erişimi. Her adım tıklanıp kaynakta gösterilir.
clang Static Analyzer aynı satırı "Called function pointer is null" olarak ayrıca bulur.

### 3.4 Örnek: D21 – kesme ile görev arasında veri yarışı (`g_rx_count`)

* `Core/Src/stm32f7xx_it.c:20`: `USART3_IRQHandler` içinde `g_rx_count++`.
* `App/Src/comm.c:72`: `comm_task` içinde `g_rx_count = g_rx_count - last_count;` (oku-değiştir-yaz), kritik bölge yok,
  değişken `volatile` değil.

Bu bulguyu esqa'nın eşzamanlılık analizi verir (harici araç bulmaz). Kanıt adımları: Mimari → Global değişkenler
tablosunda `g_rx_count`'u yazan iki fonksiyon; panelin "ilgili konumlar" listesinde kesme tarafının erişim satırı;
`USART3_IRQHandler`'ın vektör tablosundaki kesme olduğu (`Core/Src/startup_stm32f767.c`) ve `comm_task`'ın `xTaskCreate` ile
görev olarak başlatıldığı (`main.c`). Sonuç: görev 72. satırda değeri okuduktan sonra kesme gelirse artış kaybolur.

### 3.5 Örnek: D46 – görev stack taşması (`logger` görevi)

`main.c:79`'da `logger` görevine `LOGGER_TASK_STACK_WORDS` (128 kelime = 512 bayt) ayrılmış. Zincir
`logger_task → logger_flush → memcpy`: `logger_flush` tek başına 4128 bayt (`char block[4096]`). Kanıt: GCC'nin
`-fstack-usage` çıktısı. Panelde verilen `esqa analyze . --only freertos,…` komutu raporu yeniden üretir; çerçeve
boyutu doğrudan da görülebilir:

```bash
arm-none-eabi-gcc -c -O2 -std=gnu11 -mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard -fstack-usage \
  -ICore/Inc -IApp/Inc -IMiddlewares/Third_Party/FreeRTOS/Source/include \
  -IMiddlewares/Third_Party/FreeRTOS/Source/portable/GCC/ARM_CM7/r0p1 -DSTM32F767xx \
  App/Src/logger.c -o /tmp/logger.o && grep logger_flush /tmp/logger.su
# App/Src/logger.c:34:6:logger_flush	4128	static
```

(Derleyici, analizde kullanılanla aynı olmalıdır: panelin GCC komutundaki yol. Newlib'i olmayan bir
`arm-none-eabi-gcc` `stdio.h` bulamaz.)

### 3.6 Örnek: D49 – bağımlılık açığı (FreeRTOS 10.4.1)

Panelde ilk komut sürümün okunduğu satırı gösterir:
`grep -n -i -E version Middlewares/Third_Party/FreeRTOS/Source/include/task.h` → `tskKERNEL_VERSION_NUMBER "V10.4.1"`.
esqa'nın açık veritabanında (`backend/esqa/data/vulndb.json`) CVE-2021-31571 için etkilenen aralık
"10.4.3 öncesi"dir; 10.4.1 bu aralıktadır. "Bu yapılandırmada uygulanamaz" etiketli CVE'ler (ör. MPU portlarına
özgü olanlar) kullanılan port (`ARM_CM7`) kontrol edilerek ayrılmıştır, bilgi amaçlıdır.

### 3.7 Örnek: MISRA ihlali

MISRA bulguları sözdizimseldir: ihlal kodun biçiminden kesin çıkar. Komut cppcheck'i `--addon=misra` ile çalıştırır;
çıktıda `[misra-c2012-X.Y]` satırı görünür. Kuralın metni MISRA C:2012 belgesindedir (telif nedeniyle esqa'da yoktur;
`misra.options.rule_texts` ile kurumun kendi kopyası verilebilir). 2.3–2.5, 5.6–5.9, 8.5–8.7 tüm programa bakan
kurallardır; komut bütün dosyaları içerir.

### 3.8 Tüm kasıtlı hataların listesi

Örnek projedeki 46 kasıtlı hatanın her biri için konum, bulan araçlar ve raporlanan kural
[accuracy-report.md](accuracy-report.md) içindedir; yeniden üretmek için:

```bash
esqa evaluate samples/demo-firmware --out /tmp/accuracy.md --min-recall 100
```

Kaynak kodda her hata `DEFECT:Dxx` yorumuyla işaretlidir; `grep -rn "DEFECT:D21" samples/demo-firmware` ile bulunur.

## 4. "Bu yanlış alarm" itirazı

1. **Komutu birlikte çalıştırın.** Araç aynı satırı raporluyorsa bulgu esqa'nın uydurması değildir; soru, aracın
   kararının bu bağlamda geçerli olup olmadığıdır.
2. **Yolu birlikte izleyin.** Yol duyarlı bulgularda (GCC `-fanalyzer`, clang Static Analyzer) her adım bir dal
   kararıdır. Mühendis bir adımın gerçekte imkânsız olduğunu gösterirse (ör. donanım o değeri asla vermez) bulgu
   yanlış pozitiftir.
3. **Kaydedin.** Bulgular → panel → Değerlendirme: "Yanlış pozitif", gerekçe ve isim. Karar parmak izine bağlanır;
   sonraki analizlerde satır kaysa da korunur, raporlarda gerekçesiyle listelenir. Kodda kalıcı kayıt için
   `// esqa-suppress[kural]: gerekçe`, sapma için `esqa-deviation` (bkz. `docs/03` §8.3).
4. **Kalıp ise esqa düzeltilir.** Aynı nedenli yanlış alarm birçok yerde çıkıyorsa kök neden esqa'da test ile
   düzeltilir; bilinen kalıplar `docs/03` §8.5'te gerekçeleriyle listelidir.

Örnekten bir ders: örnek projenin "temiz" `ringbuf.c` dosyasında cppcheck üç `misra-c2012-10.8` raporluyordu ve bunlar
önce "yanlış pozitif" sayılmıştı. Komutla yeniden üretilip sütuna bakılınca raporun dış dönüşümü değil,
`RINGBUF_MASK` makrosundaki `(uint16_t)(RINGBUF_SIZE - 1U)` dönüşümünü gösterdiği anlaşıldı. MISRA C:2012 Ek D.7'ye
göre sabit ifade `256U - 1U`'nun essential type'ı değeri (255) taşıyan en küçük tiptir, `unsigned char`;
`uint16_t`'ye dönüştürmek daha geniş tipe dönüşümdür. Araç haklıydı; kod düzeltildi. Yanlış alarm kararı da
kanıtla verilmelidir.

## 5. Sınırlar (sorulursa)

* Statik analiz çalışma zamanı mantık hatalarını bulmaz. Örnek projedeki L01–L04 (ters bölücü oranı, kilit sırası
  tersliği, periyodik görevde meşgul bekleme, sıra numarası taşması) kasıtlı olarak bırakılmıştır ve bulunmaz;
  doğruluk raporunda ayrıca listelenir.
* Sonuçlar analiz edilen derleme yapılandırmasına bağlıdır (`compile_commands.json` / `esqa.yml`). Derlemeye girmeyen
  dosyalardaki bulgular "Derlemede yok" etiketiyle ayrılır.
* Uyumluluk iddia edilmez: Standartlar sayfası otomatik kontrolleri ve manuel inceleme gereken maddeleri ayırır.
