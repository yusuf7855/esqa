# Crazyflie 2.x firmware – örnek yapılandırma ve sonuçlar

Bu dizin, [docs/06 – Gerçek proje değerlendirmesi](../../docs/06-gercek-proje-degerlendirmesi.md) belgesindeki
vaka çalışmasının tekrarlanabilmesi için gereken dosyaları içerir. Crazyflie kaynak kodu bu depoya dahil değildir.

| Dosya | İçerik |
|---|---|
| `esqa.yml` | `bitcraze/crazyflie-firmware` (commit `2231bbf`, CF2 platformu) için esqa yapılandırması: üçüncü taraf ayrımı, include dizinleri, define'lar, derleyici bayrakları, yaklaşık `autoconf.h`, gerekçeli ve süreli dört bastırma (iki stack/analyzer yolu, iki `ASSERT` ile sınırlanan `memcpy`) |
| `kconfig_defaults.py` | Kconfig `default` değerleri + bir defconfig'ten yaklaşık `autoconf.h` üreten yardımcı betik (yalnız metin işler, projeden hiçbir şey çalıştırmaz) |
| `results/crazyflie-2231bbf.cdx.json` | Analizin ürettiği CycloneDX 1.5 SBOM |
| `results/crazyflie-2231bbf-summary.md` | Analizin Markdown özeti (PR/MR yorumu biçimi) |

Tekrar üretmek için:

```bash
git clone https://github.com/bitcraze/crazyflie-firmware.git
git -C crazyflie-firmware checkout 2231bbf
git -C crazyflie-firmware submodule update --init vendor/CMSIS vendor/FreeRTOS vendor/libdw1000
esqa analyze crazyflie-firmware -c examples/crazyflie/esqa.yml --no-build -f all -o reports
```

`autoconf.h` yaklaşıklığını yeniden üretmek için (çıktıyı `esqa.yml` içindeki `generated_headers.autoconf.h`
alanına yapıştırın):

```bash
python3 -I examples/crazyflie/kconfig_defaults.py crazyflie-firmware crazyflie-firmware/configs/cf2_defconfig
```

Derlemeli analiz (RAM/Flash ve gerçek `autoconf.h`) için önce proje kendi derleme sistemiyle derlenir; `esqa.yml`
bu çıktıları (`compile_commands.json`, `build/cf2.elf`, `build/cf2.map`) bulursa kullanır, bulamazsa yukarıdaki
derlemesiz moda döner:

```bash
cd crazyflie-firmware && make cf2_defconfig && bear --output compile_commands.json -- make && cd ..
esqa analyze crazyflie-firmware -c examples/crazyflie/esqa.yml --no-build -f all -o reports
```
