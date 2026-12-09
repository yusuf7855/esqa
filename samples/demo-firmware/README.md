# demo-firmware – bilinçli hatalı örnek gömülü proje

> **Uyarı:** Bu proje esqa'nın analiz doğruluğunu ölçmek için **kasıtlı olarak hatalı** yazılmıştır. Hiçbir ürün
> veya donanımda kullanılmamalıdır.

STM32F767ZI (Cortex-M7) üzerinde FreeRTOS 10.4.1 ile çalışan, yol kenarı izleme ünitesi (wayside monitoring unit)
temalı küçük bir uygulama. Kod `arm-none-eabi-gcc` ile gerçekten derlenir; ELF, map, `.su` (fonksiyon başına stack) ve
`.ci` (çağrı grafiği) dosyaları üretilir. Böylece esqa'nın derleme tabanlı analizörleri (GCC uyarıları, clang-tidy,
cppcheck), bellek analizi (RAM/Flash, stack, FreeRTOS görev stack'leri) ve güvenlik analizleri gerçek bir hedef
üzerinde sınanır.

## Yapı

| Yol | İçerik |
|---|---|
| `Core/Src/main.c` | Saat/çevre birimi başlatma, FreeRTOS görevlerinin oluşturulması |
| `Core/Src/stm32f7xx_it.c` | Kesme işleyicileri (USART3, TIM2) |
| `Core/Src/startup_stm32f767.c`, `system_stm32f7.c`, `syscalls.c` | Başlangıç kodu, vektör tablosu, newlib stub'ları |
| `App/Src/comm.c` | UART komut kanalı (görev + ISR ile paylaşılan sayaçlar) |
| `App/Src/protocol.c` | İkili çerçeve ayrıştırıcı ve komut tablosu |
| `App/Src/config_store.c` | Flash'ta saklanan yapılandırma |
| `App/Src/control.c`, `motor.c` | Kontrol döngüsü ve motor sürücüsü (bilinçli döngüsel bağımlılık) |
| `App/Src/sensor.c` | ADC örnekleme, filtreleme, kalibrasyon |
| `App/Src/logger.c` | Paylaşılan log tamponu ve logger görevi |
| `App/Src/crypto_util.c` | Bakım arayüzü kimlik doğrulaması |
| `App/Src/telemetry.c` | Telemetri yayını – **statik analizin kapsamı dışındaki** hatalar (L01–L04) |
| `App/Src/ringbuf.c`, `crc16.c` | **Temiz referans modüller** – orta ve üzeri bulgu üretmemeleri beklenir |
| `Middlewares/Third_Party/FreeRTOS` | Satıcı kodu (üçüncü taraf olarak işaretli; SBOM ve zafiyet eşleme için) |
| `esqa.yml` | esqa proje yapılandırması (derleme komutu, ELF/map yolları, kalite kapısı) |
| `expected_findings.yaml` | Doğruluk ölçümünün referans listesi (ground truth) |

## Hata kataloğu

Her hata kaynak kodda `DEFECT:<id>` yorumu ile işaretlidir; satır numaraları bu işaretlerden çözülür, bu nedenle kod
değiştiğinde referans listesinin güncellenmesi gerekmez. Ayrıntılı açıklama, eşleşme ölçütü ve (tespit edilemeyenler
için) neden `expected_findings.yaml`'dadır.

| Şartname örneği | Hatalar | Dosyalar |
|---|---|---|
| Buffer overflow | D01, D02, D03, D23, D43 | comm.c, sensor.c, config_store.c, logger.c, crypto_util.c |
| Integer overflow | D04, D05, D06, D36 | config_store.c, protocol.c, sensor.c, control.c |
| Uninitialized variable | D07 | sensor.c |
| Hatalı pointer kullanımı | D08–D12, D33, D48 | config_store.c, logger.c, crypto_util.c, main.c |
| Dead code | D13–D17 | control.c, config_store.c |
| Circular dependency | D18 | control.h ↔ motor.h, control.c ↔ motor.c |
| Aşırı stack kullanımı | D19, D20, D40, D46 | logger.c, config_store.c, protocol.c, main.c (logger görevi stack'i) |
| Güvensiz veri paylaşımı | D21, D22, D41, D47 | comm.c, logger.c, control.c, stm32f7xx_it.c |

Şartname listesinin dışında eklenen sınıflar: güvensiz fonksiyon/format dizgesi (D24), sabit kodlu anahtar ve parola,
zayıf rastgelelik, sabit zamanlı olmayan karşılaştırma (D25, D26, D44, D45), haberleşme protokolü veri doğrulama
(D27, D28), kodlama standardı (D29, D32, D34, D35, D39), fonksiyon karmaşıklığı (D30), kod tekrarı (D31) ve gömülü
FreeRTOS sürümündeki bilinen CVE'ler (D49). D37, D38 ve D42 numaraları kullanılmamaktadır (numaralandırmadaki
boşluklar; toplam 46 hata).

### Statik analizin kapsamı dışındaki hatalar (L01–L04)

`App/Src/telemetry.c` dil ve kodlama kuralları açısından doğru, ancak gereksinim, zamanlama bütçesi veya görevler arası
kilit protokolü açısından hatalı kod içerir. Bu hatalar **tespit oranına dahil edilmez**; raporda neden statik analizle
bulunamadıkları ve hangi doğrulama yöntemiyle bulunacakları gösterilir:

| ID | Hata | Bulan yöntem |
|---|---|---|
| L01 | Pil gerilimi bölücü oranı ters uygulanmış (SRS-PWR-012) | Gereksinim tabanlı birim testi, şemaya karşı kod incelemesi |
| L02 | `telemetry` ve `logger` görevleri arasında kilit sırası tersliği (deadlock) | Global kilit sırası kuralı, ThreadSanitizer'lı host derlemesi, model denetimi |
| L03 | 1 ms periyotlu görevde ≥ 2,8 ms meşgul bekleme | WCET analizi, DWT çevrim sayacı / FreeRTOS çalışma zamanı istatistikleri |
| L04 | 16 bitlik sıra numarası karşılaştırması taşmadan sonra tüm çerçeveleri reddeder | Sayaç taşması senaryolu protokol testi, fuzzing |

## Derleme

```bash
make -j4 all compiledb
```

`arm-none-eabi-gcc` gereklidir (esqa Docker imajında kuruludur). Derleme yapılmadan da analiz edilebilir
(`--no-build`); bu durumda ELF/map/stack bilgisine dayanan analizler atlanır ve raporda nedeni belirtilir.

## Analiz ve doğruluk ölçümü

```bash
esqa analyze samples/demo-firmware --out build/esqa
```

```bash
esqa evaluate samples/demo-firmware --out docs/accuracy-report.md --min-recall 100
```

`esqa evaluate` her `DEFECT:` işaretinin ±tolerans satırında beklenen hata sınıfıyla (CWE, bulgu türü veya kural)
eşleşen bir bulgu arar; aynı satırdaki ilgisiz bir bulgu (ör. bir MISRA notu) tespit sayılmaz. Güncel sonuçlar:
[docs/accuracy-report.md](../../docs/accuracy-report.md). Aynı ölçüm `backend/tests/test_accuracy.py` ile regresyon
testi olarak çalışır (`pytest --run-slow`).

> Otomatik analiz sonuçları standartlara veya güvenlik gereksinimlerine uygunluğu tek başına kanıtlamaz; tespit oranı
> yalnızca bu örnek projedeki hatalar için geçerlidir.
