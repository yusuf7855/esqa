# Kurulum Kılavuzu

esqa iki biçimde kullanılır:

* **Sunucu** – web arayüzü + REST API + analiz kuyruğu (ekip kullanımı, geçmiş, triage, raporlar).
* **Komut satırı / CI** – `esqa analyze` / `esqa ci` ile tek seferlik analiz ve kalite kapısı.

İkisi de aynı Python paketidir; en kolay ve **önerilen** kurulum, tüm analiz araçlarını sabit sürümlerle içeren
Docker imajıdır.

## İçindekiler

1. [Sistem gereksinimleri](#1-sistem-gereksinimleri)
2. [Docker ile kurulum (önerilen)](#2-docker-ile-kurulum-önerilen)
3. [Linux'a doğrudan kurulum](#3-linuxa-doğrudan-kurulum)
4. [Windows ve macOS](#4-windows-ve-macos)
5. [Kurulumun doğrulanması](#5-kurulumun-doğrulanması)
6. [Sunucu yapılandırması](#6-sunucu-yapılandırması)
7. [Kurumsal ağ, vekil sunucu ve internetsiz (air-gapped) ortam](#7-kurumsal-ağ-vekil-sunucu-ve-internetsiz-ortam)
8. [Yedekleme, güncelleme, kaldırma](#8-yedekleme-güncelleme-kaldırma)
9. [Sorun giderme](#9-sorun-giderme)

---

## 1. Sistem gereksinimleri

| Bileşen | En az | Önerilen |
|---|---|---|
| İşletim sistemi | Linux x86-64 / arm64 (Docker ile her platform) | Ubuntu 24.04 LTS |
| CPU | 2 çekirdek | 8+ çekirdek (analizörler paralel çalışır) |
| Bellek | 4 GB | 16 GB (büyük projelerde clang-tidy ve GCC analyzer) |
| Disk | 5 GB (imaj ~2 GB + veri) | 20 GB+ (analiz geçmişi, git çalışma alanları) |
| Python (doğrudan kurulum) | 3.10 | 3.12 |

Analiz edilen proje için: kaynak kod ve (bellek/stack analizi için) **derlenebilir** olması. Derleme komutu `esqa.yml`
içinde verilir; ARM GNU Toolchain (`arm-none-eabi-gcc`) imajda hazırdır. Farklı bir derleyici sürümü gerekiyorsa
bkz. [kullanım kılavuzu – derleme](03-kullanim-kilavuzu.md#derleme-ve-bellek-analizi).

### Kullanılan araçlar ve doğrulanmış sürümler

| Araç | Sürüm | Görev |
|---|---|---|
| cppcheck (+ MISRA eklentisi) | 2.13 | Genel statik analiz, MISRA C:2012 |
| clang-tidy | 18 | CERT, bugprone, clang static analyzer |
| GCC (`-fanalyzer`, `-Wall -Wextra ...`) | 13.3 | Derleyici uyarıları, veri akışı analizi |
| arm-none-eabi-gcc | 13.2 | Firmware derlemesi, `.su`/`.ci` stack dosyaları, map dosyası |
| semgrep | 1.188 | Gömülü C güvenlik kuralları (esqa kural seti) |
| gitleaks | 8.21.2 | Gizli bilgi / anahtar taraması |
| lizard | 1.17+ | Karmaşıklık ölçümü |
| libclang | 16+ | Çağrı grafiği, global değişken ve kod modeli |
| WeasyPrint (isteğe bağlı) | 60+ | PDF rapor |

Doğruluk regresyon testi (`pytest --run-slow`) bu sürümlerle doğrulanmıştır; ayrıca macOS (arm64) üzerinde
cppcheck 2.22, LLVM/clang-tidy 23, GCC 16.2 ve Arm GNU Toolchain 15.3 ile de geçer. Araçları güncelledikten sonra bu testi
tekrar çalıştırın; araç sürümü değiştiğinde bulgular değişebilir.

---

## 2. Docker ile kurulum (önerilen)

### 2.1 İmajın oluşturulması

```bash
git clone <esqa deposu> esqa && cd esqa
docker build -t esqa:1.0.0 .
```

Çok aşamalı derleme: (1) Node 22 ile web arayüzü derlenir ve tip denetiminden geçirilir, (2) Python paketi (wheel)
oluşturulur, (3) Ubuntu 24.04 tabanlı çalışma imajına cppcheck, clang-tidy, GCC, ARM GNU Toolchain + newlib, semgrep
(ayrı sanal ortamda), gitleaks (sürüm sabit, SHA-256 doğrulamalı) ve esqa kurulur. Derlemenin sonunda `esqa doctor`
çalışır; bir araç eksikse imaj derlemesi başarısız olur.

İmaj kök olmayan `esqa` kullanıcısıyla (uid 10001) çalışır, veriyi `/data` biriminde tutar ve `HEALTHCHECK` içerir.

### 2.2 Sunucu olarak çalıştırma

```bash
export ESQA_API_TOKEN=$(openssl rand -hex 24)   # API ve arayüz erişim anahtarı
mkdir -p projects                                 # yerel firmware kopyaları buraya
docker compose up -d --build
```

Tarayıcıda `http://<sunucu>:8000` adresini açın; ilk girişte API anahtarı sorulur. `docker-compose.yml`:

* `esqa-data` birimi → `/data` (veritabanı, git çalışma alanları),
* `./projects` → `/projects` (arayüzde proje eklerken yol olarak `/projects/<ad>` girin),
* `ESQA_ALLOWED_ROOTS=/projects:/data/workspace` – yalnızca bu dizinler altındaki projeler kaydedilebilir.

Analiz firmware'i derler ve projeye `.esqa/` dizini yazar; bu nedenle `./projects` konteyner kullanıcısı tarafından
yazılabilir olmalıdır. Kendi kullanıcı kimliğinizle çalıştırmak için:

```bash
ESQA_UID=$(id -u) ESQA_GID=$(id -g) docker compose up -d
```

(Farklı bir uid kullanıyorsanız `esqa-data` biriminin sahipliğini de buna göre ayarlayın.)

### 2.3 Komut satırı / CI olarak çalıştırma

```bash
docker run --rm -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" -e HOME=/tmp esqa:1.0.0 analyze . --format html,sarif,json
docker run --rm -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" -e HOME=/tmp -e GITHUB_TOKEN esqa:1.0.0 ci .
```

`--user` ile konteyner sizin kullanıcı kimliğinizle çalışır; böylece projeye yazılan `.esqa/` raporları ve derleme
çıktıları size ait olur. `HOME=/tmp`, semgrep gibi araçların ayar dizinini yazılabilir bir yere taşır.

CI şablonları için bkz. [CI/CD entegrasyonu](05-ci-cd-entegrasyonu.md).

---

## 3. Linux'a doğrudan kurulum

Ubuntu 24.04 için (Debian 12 ve Ubuntu 22.04'te paket adları aynıdır; sürümler farklı olabilir):

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv git make cppcheck clang-tidy gcc g++ \
    gcc-arm-none-eabi libnewlib-arm-none-eabi libstdc++-arm-none-eabi-newlib \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core
```

gitleaks (sürüm sabit, sağlama toplamı doğrulamalı):

```bash
curl -fsSL -o /tmp/gitleaks.tgz https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz
echo "5bc41815076e6ed6ef8fbecc9d9b75bcae31f39029ceb55da08086315316e3ba  /tmp/gitleaks.tgz" | sha256sum -c -
sudo tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks
```

semgrep (kendi sanal ortamında) ve esqa:

```bash
python3 -m venv ~/.local/share/semgrep-venv
~/.local/share/semgrep-venv/bin/pip install "semgrep==1.188.0"
sudo ln -s ~/.local/share/semgrep-venv/bin/semgrep /usr/local/bin/semgrep

python3 -m venv ~/.local/share/esqa-venv
~/.local/share/esqa-venv/bin/pip install "./backend[pdf]"       # PostgreSQL için: "./backend[pdf,postgres]"
sudo ln -s ~/.local/share/esqa-venv/bin/esqa /usr/local/bin/esqa
```

Web arayüzü (sunucu kullanımı için; yalnızca CLI kullanılacaksa gerekmez):

```bash
cd frontend && npm ci && npm run build      # çıktı: backend/esqa/web (paket ile birlikte kurulur)
cd .. && ~/.local/share/esqa-venv/bin/pip install "./backend[pdf]"   # arayüzü pakete dahil etmek için yeniden kurun
```

### systemd servisi

`/etc/systemd/system/esqa.service`:

```ini
[Unit]
Description=esqa – Embedded Software Quality & Security Analyzer
After=network-online.target

[Service]
User=esqa
Environment=ESQA_DATA_DIR=/var/lib/esqa
Environment=ESQA_ALLOWED_ROOTS=/srv/firmware
EnvironmentFile=-/etc/esqa/esqa.env
ExecStart=/usr/local/bin/esqa serve --host 127.0.0.1 --port 8000
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`/etc/esqa/esqa.env` (izinler `600`): `ESQA_API_TOKEN=...`

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now esqa
```

---

## 4. Windows ve macOS

### 4.1 Windows

* **Önerilen:** Docker Desktop (WSL 2 arka ucu) ile [Docker kurulumu](#2-docker-ile-kurulum-önerilen).
* **Alternatif:** WSL 2 içinde Ubuntu 24.04 kurup [Linux kurulumunu](#3-linuxa-doğrudan-kurulum) uygulayın.
  Proje dosyalarını performans için WSL dosya sistemine (`~/...`) kopyalayın; `/mnt/c/...` altında analiz yavaştır.
* STM32CubeIDE ile oluşturulan projelerde `Debug/` klasöründeki `makefile` WSL içindeki `arm-none-eabi-gcc` ile
  derlenebilir; derleme komutu `esqa.yml` içinde `build.command` olarak verilir.

### 4.2 macOS (Homebrew)

Docker Desktop ile [Docker kurulumu](#2-docker-ile-kurulum-önerilen) en az sürprizli yoldur. Doğrudan kurulumda
macOS'un üç farkı vardır:

* **`gcc` aslında Apple clang'dır.** `-fanalyzer` ve stack analizi için gereken `-fcallgraph-info` clang'da yoktur.
  `brew install gcc` ile gelen `gcc-NN` (ör. `gcc-16`) esqa tarafından otomatik bulunur; `esqa doctor` hangi
  derleyicinin kullanılacağını `gcc (host)` satırında gösterir.
* **Homebrew'un `arm-none-eabi-gcc` paketi C kütüphanesi (newlib) içermez.** Firmware derlenemez, ELF/map tabanlı
  bellek analizi boş kalır; `esqa doctor` bunu uyarı olarak gösterir. Arm'ın resmî *Arm GNU Toolchain* paketini
  ([developer.arm.com](https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads), `darwin-arm64` /
  `darwin-x86_64` `arm-none-eabi` arşivi; ya da `brew install --cask gcc-arm-embedded`) kurup `bin/` dizinini
  PATH'te Homebrew'unkinden önce verin. Diğer projelerinizi etkilememek için bağlantıları yalnız esqa'nın sanal
  ortamının `bin/` dizinine koyabilirsiniz.
* **`clang-tidy`** `brew install llvm` ile gelir ama PATH'e eklenmez (`/opt/homebrew/opt/llvm/bin/clang-tidy`).

```bash
brew install cppcheck llvm gcc
```

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -e "backend[dev,pdf]" "semgrep==1.188.0"
```

```bash
ln -sf /opt/homebrew/opt/llvm/bin/clang-tidy .venv/bin/clang-tidy
```

gitleaks için CI'daki sürümün (8.21.2) `darwin_arm64` arşivini sağlama toplamıyla doğrulayıp `.venv/bin` altına
açın; ardından `esqa doctor` çalıştırın.

---

## 5. Kurulumun doğrulanması

```bash
esqa doctor
```

Örnek çıktı (her satırda **OK** görülmelidir):

```
esqa 1.0.0  (Python 3.12.3)
  OK   architecture      (python)
  OK   clang_tidy        clang-tidy         18.1.3
  OK   cppcheck          cppcheck           2.13.0
  ...
```

Örnek projede uçtan uca deneme:

```bash
esqa analyze samples/demo-firmware --baseline none --format html
esqa evaluate samples/demo-firmware          # beklenen: Tespit 46/46
```

Geliştirici testleri:

```bash
pip install -e "backend[dev,pdf]"
cd backend && pytest                 # hızlı testler (~10 s)
pytest --run-slow                    # + tam araç zinciriyle doğruluk regresyonu
```

---

## 6. Sunucu yapılandırması

| Ortam değişkeni | Varsayılan | Açıklama |
|---|---|---|
| `ESQA_DATA_DIR` | `~/.local/share/esqa` | Veri dizini (SQLite veritabanı, çalışma alanı) |
| `ESQA_DB_URL` | `sqlite:///<data>/esqa.db` | SQLAlchemy URL. PostgreSQL: `postgresql+psycopg://kullanici:parola@sunucu/veritabani` (`postgres` eki ile) |
| `ESQA_WORKSPACE` | `<data>/workspace` | URL ile eklenen git depolarının klonlandığı dizin |
| `ESQA_API_TOKEN` | – | Tanımlıysa `/api/health` ve imzalı webhook'lar dışındaki tüm API çağrıları `Authorization: Bearer <anahtar>` ister |
| `ESQA_ALLOWED_ROOTS` | – (kısıt yok) | `:` ile ayrılmış dizinler; yerel projeler yalnızca bunların altından eklenebilir |
| `ESQA_MAX_PARALLEL_RUNS` | `1` | Aynı anda çalışan analiz sayısı |
| `ESQA_BUILD_POLICY` | `manual` | Analiz edilen dalın `esqa.yml` → `build.command` komutunun sunucuda ne zaman çalışacağı: `manual` (yalnız UI/API'den başlatılan analizlerde; webhook ile tetiklenenlerde çalışmaz), `always`, `never` |
| `ESQA_AI` | açık | `off` "Yapay zekâ ile düzelt" özelliğini kapatır |
| `ESQA_AI_URL` | `http://127.0.0.1:11434` | Yerel Ollama sunucusu. Yalnız `localhost`/loopback adresleri kabul edilir; kod makineden çıkmaz |
| `ESQA_AI_MODEL` | `qwen2.5-coder:7b` | Öneri üreten model (`ollama pull <model>` ile indirilir) |

**Güvenlik önerileri**

* Sunucuyu ağa açıyorsanız mutlaka `ESQA_API_TOKEN` ve `ESQA_ALLOWED_ROOTS` tanımlayın. Anahtarsız ve
  loopback dışı bir adreste `esqa serve` başlangıçta uyarı verir.
* **Build komutu = depodan gelen kod.** `build.command` analiz edilen dalın `esqa.yml` dosyasından okunur; depoya
  push yetkisi olan herkes onu değiştirebilir. Bu yüzden varsayılan `ESQA_BUILD_POLICY=manual` webhook ile
  tetiklenen analizlerde build'i çalıştırmaz (bellek analizi mevcut ELF/map dosyalarını, stack analizi esqa'nın
  kendi derlemesini kullanır; araç tablosunda neden belirtilir). `always` seçecekseniz sunucuyu Docker
  konteynerinde, sırsız (git kimlik bilgisi yalnız okuma yetkili) ve ayrı bir kullanıcıyla çalıştırın. Derleyici
  bayrakları `compile_commands.json`'dan yalnızca beyaz listeyle (`-std`, `-mcpu/-mthumb/-mfpu/-mfloat-abi`,
  `-I`, `-D`) alınır; `-fplugin`, `-wrapper`, `-specs` gibi kod yükleyen bayraklar hiçbir zaman aktarılmaz.
* TLS için önüne bir ters vekil (nginx, Traefik) koyun. Analiz ilerlemesi Server-Sent Events ile aktığından
  tamponlamayı kapatın:

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_buffering off;              # SSE (/api/runs/<id>/events)
    proxy_read_timeout 1h;
    client_max_body_size 200m;        # CI sonuç yükleme (/api/runs/import)
}
```

* Webhook URL'si proje başına gizli bir anahtar içerir (Ayarlar sayfası); GitHub'da aynı anahtarı *Secret* olarak
  girin (HMAC-SHA256 imzası doğrulanır), GitLab'da *Secret token* olarak girin.
* Kaynak kod görüntüleyici yalnızca proje kökü altındaki kaynak dosyalarını sunar (dizin dışına çıkma ve kaynak
  olmayan dosya türleri engellenir).

**Veritabanı:** Tek sunucu ve küçük/orta ekipler için SQLite (WAL kipi) yeterlidir. Çok kullanıcılı, yoğun kullanım
için PostgreSQL önerilir; API test paketi her iki veritabanında da çalıştırılır.

---

## 7. Kurumsal ağ, vekil sunucu ve internetsiz ortam

### TLS denetimi yapan kurumsal vekil

İmaj derlenirken kurumun kök sertifikası (veya sertifika paketi) BuildKit gizlisi olarak verilir; imaja eklenir ve
npm, pip, curl, git tarafından kullanılır:

```bash
docker build --secret id=extra_ca,src=/etc/ssl/certs/kurum-ca-paketi.pem -t esqa:1.0.0 .
```

HTTP vekili için standart değişkenler: `docker build --build-arg HTTPS_PROXY=http://vekil:3128 ...`

### İnternetsiz (air-gapped) ortam

esqa analiz sırasında **internete ihtiyaç duymaz**: zafiyet veritabanı (`esqa/data/vulndb.json`), semgrep ve gitleaks
kuralları pakete gömülüdür; semgrep yerel kural dosyalarıyla ve telemetri kapalı çalışır. OSV.dev sorgusu yalnızca
`dependency_vulns.options.online: true` ile açılır.

esqa, çağırdığı her araca `SEMGREP_ENABLE_VERSION_CHECK=0` ve `SEMGREP_SEND_METRICS=off` verir; Docker imajında
da bu değişkenler tanımlıdır. Bunlar olmadan semgrep, sürüm sorgusunda (`semgrep --version`, araç keşfi ve
`esqa doctor` bunu çağırır) güncelleme sunucusuna bağlanmaya çalışır. Dışarıya yolu olmayan bir ağda bağlantı zaman
aşımına uğrayana kadar bekler ve her analiz 60–100 s gecikir. Ortamda aynı değişken önceden tanımlıysa esqa onu
değiştirmez.

İmajı internet erişimli bir makinede oluşturup taşıyın:

```bash
docker save esqa:1.0.0 | gzip > esqa-1.0.0.tar.gz      # bağlantılı makine
docker load < esqa-1.0.0.tar.gz                          # kapalı ağ
```

Kuruma özel zafiyet kayıtları aynı JSON biçiminde eklenebilir (`analyzers.dependency_vulns.options.extra_db`).

---

## 8. Yedekleme, güncelleme, kaldırma

* **Yedekleme:** SQLite için `esqa.db` dosyası (çalışırken tutarlı kopya: `sqlite3 esqa.db ".backup yedek.db"`),
  PostgreSQL için `pg_dump`. Triage kararları ve manuel incelemeler veritabanındadır; proje yapılandırması (`esqa.yml`)
  ve satır içi sapmalar kaynak kodla birlikte git'te tutulur.
* **Güncelleme:** Önce veritabanını yedekleyin, yeni imajı derleyin ve `docker compose up -d` ile değiştirin.
  Sunucu açılışta şemayı **eklemeli** olarak günceller (eksik tablo, sütun ve indeksler eklenir, mevcut veri
  korunur; yapılan değişiklikler günlüğe yazılır). Daha yeni bir esqa sürümünün yazdığı veritabanı eski sürümle
  açılmaz (sessizce yanlış okunmak yerine açık bir hata verilir). Bulgu parmak izleri kural kimliği, dosya, fonksiyon
  ve normalleştirilmiş kaynak satırından üretildiği için sürüm güncellemesinden etkilenmez (aracın kural kimliği
  değişmedikçe); triage kararları korunur. Git baseline önbelleği (`.esqa/baselines`) motor sürümü değişince
  otomatik geçersiz olur.
* **Kaldırma:** `docker compose down -v` (birim dahil) veya sanal ortamları ve veri dizinini silin.

---

## 9. Sorun giderme

| Belirti | Neden / çözüm |
|---|---|
| `esqa doctor` bir aracı **YOK** gösteriyor | Aracı kurun veya `esqa.yml` içinde `analyzers.<ad>: false` ile kapatın. Eksik araç analizi durdurmaz; ilgili standart kontrolleri "değerlendirilmedi" olur. |
| Bellek/stack sonuçları boş | Derleme yapılmadı veya ELF/map bulunamadı. `build.command`, `build.elf`, `build.map` ayarlarını ve derleme bayraklarında `-fstack-usage -fcallgraph-info=su` / `-Wl,-Map=` olduğunu kontrol edin. |
| clang-tidy / kod modeli çok sayıda "header bulunamadı" hatası | `compile_commands.json` üretin (`bear -- make` veya CMake `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) ya da `sources.include_dirs` tanımlayın. |
| CI'da `baseline git referansı bulunamadı` uyarısı | Sığ klon: GitHub'da `fetch-depth: 0`, GitLab'da `GIT_DEPTH: 0` kullanın. esqa bu durumda kayıtlı geçmişe geri döner. |
| Arayüz "missing or invalid API token" diyor | Sunucuda `ESQA_API_TOKEN` tanımlı; arayüzde aynı anahtarı girin. |
| Webhook 403 | URL'deki anahtar veya GitHub *Secret* / GitLab *Secret token* proje ayarlarındakiyle aynı olmalı. |
| PDF raporu 501 | WeasyPrint kurulu değil: `pip install "esqa[pdf]"` ve pango kütüphaneleri. |
