# Klipper (STM32F407) örnek yapılandırması

[Klipper](https://github.com/Klipper3d/klipper) 3B yazıcı firmware'i esqa'nın ikinci gerçek proje değerlendirmesinde
kullanıldı ([docs/06 Kısım C](../../docs/06-gercek-proje-degerlendirmesi.md#kısım-c--vaka-çalışması-klipper-mcu-firmware)).
Klipper RTOS kullanmaz, 12 mimariyi aynı ağaçta tutar ve yapılandırmasını Kconfig ile derleme sırasında üretir.

`make_esqa_yml.py`, derleme yapmadan STM32F407 (USB seri) yapılandırmasını analiz etmek için bir `esqa.yml` yazar:

* `autoconf.h`: bu yapılandırmanın seçenekleri. Kaynakların kullandığı diğer `CONFIG_` sembolleri Klipper'ın kendi
  üretecinde olduğu gibi 0 tanımlanır.
* `board/*.h` sarmalayıcıları: derlemenin oluşturduğu `out/board → src/stm32` ve
  `out/board-generic/board → src/generic` bağlantılarının yerine geçer.
* Diğer mimarilerin dizinlerini, ana makine kodunu (`klippy/`, `scripts/`) ve testleri hariç tutar; `lib/` üçüncü
  taraf olarak işaretlenir.

```bash
python3 make_esqa_yml.py /yol/klipper
```

```bash
esqa analyze /yol/klipper --no-build -f all -o reports
```

Seçenek değerleri tipik bir STM32F407 + USB seçimidir, doğrulanmış bir `.config` değildir. Gerçek bir kurulumda
`make menuconfig` ile üretilen `out/autoconf.h` içeriği kullanılmalıdır.
