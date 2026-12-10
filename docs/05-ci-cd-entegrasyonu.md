# CI/CD ve Git Entegrasyonu

Bu belge esqa'nın sürekli entegrasyon hatlarına, birleştirme (merge/pull request) onayına ve merkezi sunucuya nasıl
bağlanacağını anlatır. Hazır şablonlar `ci/` dizinindedir.

| Şablon | Hedef |
|---|---|
| [`ci/github-actions.yml`](../ci/github-actions.yml) | GitHub Actions (PR + push, SARIF → Code scanning, PR yorumu) |
| [`ci/gitlab-ci.yml`](../ci/gitlab-ci.yml) | GitLab CI (`include:` ile; Code Quality, JUnit, CycloneDX raporları, MR yorumu) |
| [`ci/Jenkinsfile`](../ci/Jenkinsfile) | Jenkins Multibranch Pipeline (JUnit, isteğe bağlı Warnings NG) |

---

## 1. İki entegrasyon modeli

| | **A. CI hattında analiz** (önerilen) | **B. Merkezi sunucu + webhook** |
|---|---|---|
| Nerede çalışır | CI işi içinde, esqa Docker imajıyla | esqa sunucusunda, yönetilen git klonunda |
| Birleştirmeyi engeller mi | **Evet** – iş başarısız olur (çıkış kodu 1), dal koruması/"Pipelines must succeed" birleştirmeyi durdurur | Hayır (yalnız izleme) |
| Geçmiş / arayüz | `--upload` ile sunucuya aktarılır | Doğrudan |
| Build komutu | CI işinde çalışır (zaten depo kodu çalıştıran ortam) | `ESQA_BUILD_POLICY`'ye tabidir |
| Gereken | Docker imajı, CI değişkenleri | Ağdan erişilebilir sunucu, webhook |

İkisi birlikte kullanılabilir: kapı kararı CI'da verilir, sonuç `ESQA_URL` tanımlıysa sunucudaki proje geçmişine
yüklenir ve web arayüzünde trend/karşılaştırma olarak görünür.

```mermaid
sequenceDiagram
  actor Dev as Geliştirici
  participant Git as GitHub / GitLab
  participant CI as CI işi (esqa imajı)
  participant S as esqa sunucusu
  Dev->>Git: push / merge request
  Git->>CI: hat tetiklenir (tam geçmiş)
  CI->>CI: esqa ci: sağlayıcı algıla → baseline = git:origin/<hedef>
  CI->>CI: merge-base'i geçici worktree'de analiz et (önbellekli)
  CI->>CI: HEAD'i analiz et → yeni / mevcut / düzeltilen
  CI->>Git: SARIF, Code Quality, JUnit, CycloneDX artefaktları
  CI->>Git: MR/PR özet yorumu (tek yorum, her hatta güncellenir)
  CI-->>S: --upload (isteğe bağlı)
  CI->>Git: çıkış kodu 0 (geçti) / 1 (kapı) / 2 (hata)
  Git->>Dev: birleştirme izni ya da engel
```

---

## 2. `esqa ci` komutu

CI için tek giriş noktasıdır; `esqa analyze`'ın üzerine sağlayıcı algılama, baseline seçimi, sabit adlı rapor seti
ve yorum yayınlamayı ekler.

```bash
esqa ci . --out esqa-reports
```

### 2.1 Sağlayıcı algılama

| Sağlayıcı | Algılama | MR/PR bilgisi | Yorum |
|---|---|---|---|
| GitHub Actions | `GITHUB_ACTIONS=true` | `GITHUB_EVENT_NAME=pull_request*`, `GITHUB_BASE_REF`, olay dosyasındaki PR numarası | `GITHUB_TOKEN` ile PR yorumu + job summary |
| GitLab CI | `GITLAB_CI=true` | `CI_MERGE_REQUEST_IID`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME` | `ESQA_GITLAB_TOKEN` (api kapsamlı) ile MR notu |
| Jenkins | `JENKINS_URL` | `CHANGE_ID`, `CHANGE_TARGET` (Multibranch) | – (JUnit/Warnings NG) |
| Azure Pipelines | `TF_BUILD` | `SYSTEM_PULLREQUEST_TARGETBRANCH` | – |
| Bitbucket Pipelines | `BITBUCKET_BUILD_NUMBER` | `BITBUCKET_PR_DESTINATION_BRANCH` | – |
| Diğer | – | – | – (`--baseline` ile açıkça verin) |

### 2.2 Baseline seçimi

* **Merge/pull request:** `git:origin/<hedef dal>` – hedef dal ile HEAD'in *merge-base*'i analiz edilir. Hedef dal
  sonradan ilerlemiş olsa bile yalnızca **bu dalın getirdiği** bulgular "yeni" sayılır. Hedef dal yerelde yoksa
  `git fetch origin <hedef>` denenir; yine yoksa kayıtlı geçmişe (`auto`) düşülür ve uyarı yazılır.
* **Dal hattı (push):** `git:HEAD~1` – son push'un getirdiği gerilemeler.
* Elle: `--baseline branch:main`, `--baseline <run.json>`, `--baseline none`.

Baseline analizleri `.esqa/baselines/<commit>-<anahtar>.json` olarak saklanır (anahtar: yapılandırma özeti + esqa
sürümü + analizör seçimi). Bu dizini CI önbelleğine alın: aynı hedef commit'e açılan sonraki MR'lar baseline'ı
yeniden analiz etmez.

> **Tam geçmiş gerekir.** GitHub'da `fetch-depth: 0`, GitLab'da `GIT_DEPTH: "0"`, Jenkins'te `git fetch --unshallow`.
> Sığ klonda merge-base bulunamaz.

### 2.3 Üretilen dosyalar (`--out esqa-reports`, `--name esqa`)

| Dosya | Kullanım |
|---|---|
| `esqa.sarif` | GitHub Code scanning, Azure DevOps, Jenkins Warnings NG |
| `esqa.gl-code-quality.json` | GitLab MR diff görünümü (Code Quality) |
| `esqa.junit.xml` | Kapı koşulları test vakası olarak (GitLab Tests, Jenkins JUnit) |
| `esqa.cdx.json` | CycloneDX 1.5 SBOM + zafiyetler |
| `esqa.html` | Tek dosya insan okunur rapor (artefakt) |
| `esqa.md` | PR/MR yorumu ve job summary metni |
| `esqa.esqa.json` | Tam sonuç; `esqa report`, `/api/runs/import` |
| `esqa.summary.json` | Özet + kapı sonucu (başka adımlar için makine okunur) |

Biçim listesi `--format` ile değiştirilebilir (varsayılan `sarif,gitlab,junit,cyclonedx,html,md,json`; PDF için `pdf`
ekleyin).

### 2.4 Çıkış kodları

| Kod | Anlam | CI'da |
|---|---|---|
| `0` | Kalite kapısı geçti | İş başarılı |
| `1` | Kalite kapısı başarısız | İş başarısız → birleştirme engellenir |
| `2` | Hata (analiz hatası, geçersiz argüman/yapılandırma, eksik araç zinciri) | İş başarısız; **kod kalitesi kararı değildir**, altyapıyı inceleyin |

`--no-fail` ile kapı sonucu yalnızca raporlanır (geçiş dönemi için).

### 2.5 Önemli seçenekler

| Seçenek | Açıklama |
|---|---|
| `--no-build` | `build.command` çalıştırılmaz; bellek analizi mevcut ELF/map'i, stack analizi esqa'nın kendi derlemesini kullanır |
| `--only` / `--skip` | Analizör alt kümesi (örn. hızlı MR kontrolü için `--skip duplication,gitleaks`) |
| `--sarif <dosya>` | CodeQL vb. dış aracın SARIF sonucunu bulgulara kat (tekrarlanabilir; bkz. §4.1) |
| `--upload <URL>` / `--token` | Sonucu sunucuya gönder (varsayılan `$ESQA_URL`, `$ESQA_TOKEN`) |
| `--no-comment` | MR/PR yorumu yazma |
| `--project <id>` | Sunucudaki proje kimliği (varsayılan: `esqa.yml` → `name`) |

---

## 3. Kalite kapısının CI için ayarlanması

`esqa.yml` (alanların tamamı: [03-kullanim-kilavuzu.md §10](03-kullanim-kilavuzu.md)):

```yaml
quality_gate:
  enabled: true
  only_new: true                    # baseline varken yalnızca yeni bulgular; baseline yoksa tümü
  max_new: { critical: 0, high: 0 } # önem başına izin verilen yeni bulgu
  max_total: {}                     # örn. { critical: 0 } – baseline'dan bağımsız toplam sınır
  min_score: null                   # örn. 70 – genel skor alt sınırı
  max_ram_pct: 90
  max_flash_pct: 95
  block_on_secrets: true            # (yeni) gizli bilgi / sabit kimlik bilgisi
  block_on_cycles: false            # döngüsel modül bağımlılığı
```

Öneri: eski (legacy) kod tabanında `only_new: true` ile başlayın – mevcut borç birleştirmeyi engellemez, yeni borç
engellenir. Borç azaldıkça `max_total` ve `min_score` devreye alınır. Yanlış pozitif veya kabul edilen risk
kararları (triage, `esqa-suppress`, `suppressions:`) gerekçeli olarak kaydedilir ve kapı dışında kalır. Depoda zaten
bulunan bir gizli bilgi sonraki MR'ları engellemez (yeni değildir) ama raporda açık kalır: anahtarı **iptal edip
yenileyin**, sadece kaynaktan silmek yetmez (git geçmişinde kalır; `gitleaks.options.scan_history: true`).

---

## 4. GitHub Actions

1. İmajı üretin ve kayıt defterinize gönderin:
   ```bash
   docker build -t ghcr.io/<org>/esqa:1.0.0 .
   ```
   ```bash
   docker push ghcr.io/<org>/esqa:1.0.0
   ```
2. [`ci/github-actions.yml`](../ci/github-actions.yml) dosyasını firmware deposuna `.github/workflows/esqa.yml`
   olarak kopyalayın; `image:` satırını kendi imajınıza çevirin.
3. **Birleştirmeyi engelleme:** *Settings → Branches → Branch protection rule (veya Rulesets) → Require status checks
   to pass* altında `esqa` işini zorunlu yapın.
4. İsteğe bağlı: *Settings → Secrets and variables → Actions* altında `vars.ESQA_URL` ve `secrets.ESQA_TOKEN`.

Şablonun ayrıntıları:

* `container.options: --user 0` – imaj root olmayan kullanıcıyla gelir; GitHub konteyner işleri çalışma alanını
  runner kullanıcısıyla bağladığından checkout ve rapor yazımı için gereklidir.
* `permissions: security-events: write` SARIF yüklemek, `pull-requests: write` PR yorumu için.
* Fork'tan gelen PR'larda `GITHUB_TOKEN` salt okunurdur: yorum yazılamaz (iş başarısız olmaz, günlükte
  "MR/PR yorumu: başarısız" görünür); job summary ve SARIF yine çalışır.
* SARIF sonuçları *Security → Code scanning* altında, `partialFingerprints` sayesinde commit'ler arası takip edilir.
* Şablondaki action'lar (`checkout@v5`, `cache@v5`, `upload-artifact@v6`, `codeql-action@v4`) Node 24 ile çalışır ve
  Actions Runner **2.327.1 veya üstünü** ister. GitHub'ın barındırdığı runner'lar günceldir; kendi barındırdığınız
  runner ya da GitHub Enterprise Server kullanıyorsanız runner sürümünü kontrol edin.
* Şablondaki action'lar (`checkout@v5`, `cache@v5`, `upload-artifact@v6`, `codeql-action@v4`) Node 24 ile çalışır ve
  Actions Runner **2.327.1 veya üstünü** ister. GitHub'ın barındırdığı runner'lar günceldir; kendi barındırdığınız
  runner ya da GitHub Enterprise Server kullanıyorsanız runner sürümünü kontrol edin.

### 4.1 CodeQL sonuçlarını esqa'ya katmak

CodeQL veritabanı firmware derlemesi izlenerek oluşturulur. Bu yüzden CodeQL adımları derlemeyi de yapan iş içinde
çalışır, esqa da onun SARIF çıktısını okur (ayrıntı ve eşleme: kullanım kılavuzu §4.1). CodeQL'in lisansı kapalı
kaynak kod için GitHub Advanced Security gerektirir; açık kaynak ve akademik kullanım ücretsizdir.

```yaml
    steps:
      - uses: actions/checkout@v5
        with: { fetch-depth: 0 }
      - uses: github/codeql-action/init@v4
        with: { languages: c-cpp, queries: security-extended }
      - run: make -C firmware                # CodeQL bu derlemeyi izler
      - uses: github/codeql-action/analyze@v4
        with: { output: codeql-results }     # SARIF dosyaları bu dizine yazılır
      - run: esqa ci .                       # esqa.yml: sarif_import.options.files: [codeql-results/*.sarif]
```

Dosya adını sabit biliyorsanız `esqa ci . --sarif codeql-results/cpp.sarif` de kullanılabilir. GitLab ve diğer
sistemlerde CodeQL CLI doğrudan çalıştırılır:

```bash
codeql database create codeql-db --language=cpp --command="make -C firmware"
```
```bash
codeql database analyze codeql-db codeql/cpp-queries:codeql-suites/cpp-security-extended.qls --format=sarif-latest --output=codeql.sarif
```
```bash
esqa ci . --sarif codeql.sarif
```

MR hattında baseline `git:origin/<hedef>` ise baseline worktree'sinde SARIF yoktur. Bu yüzden yalnız CodeQL'in
bulduğu uyarılar *karşılaştırılmadı* olarak işaretlenir ve `max_new` koşullarına girmez. Aynı satırda esqa'nın kendi
analizörlerinden birinin de bulduğu kusurlar normal karşılaştırılır. CodeQL uyarılarına mutlak bir üst sınır
koymak için `quality_gate.max_total` kullanın. Ana dal hattında da `--sarif` veriliyorsa ve baseline `branch:main`
ise karşılaştırma tamdır.

---

## 5. GitLab CI

Firmware deposunun `.gitlab-ci.yml` dosyası:

```yaml
include:
  - project: tools/esqa            # bu deponun GitLab yolu
    ref: v1.0.0
    file: ci/gitlab-ci.yml

variables:
  ESQA_IMAGE: registry.example.com/tools/esqa:1.0.0

stages: [test]
```

* **Birleştirmeyi engelleme:** *Settings → Merge requests → Merge checks → Pipelines must succeed*.
* **MR yorumu:** *Settings → CI/CD → Variables* altında `ESQA_GITLAB_TOKEN` (api kapsamlı proje/grup erişim
  belirteci, *masked*). Yorum her hatta güncellenir; yeni yorum yığılmaz.
* Code Quality raporu MR diff'inde, JUnit raporu *Tests* sekmesinde, CycloneDX raporu (lisansa bağlı) bağımlılık
  listesinde görünür.
* Şablon `image.entrypoint: [""]` kullanır: imajın ENTRYPOINT'i `esqa` olduğundan iş betiğinin kabukta çalışması
  için gereklidir. GitLab Runner Docker yürütücüsü dosyaları herkese yazılabilir izinle oluşturduğu için root
  olmayan imaj kullanıcısı çalışma dizinine yazabilir.
* Ek argümanlar: `ESQA_ARGS: "--skip gitleaks"` gibi.

---

## 6. Jenkins

[`ci/Jenkinsfile`](../ci/Jenkinsfile) – Multibranch Pipeline için:

* Docker ajanı `args '-u root --entrypoint='` ile başlar: `docker.inside` konteyneri `cat` komutuyla ayakta tutar;
  imajın ENTRYPOINT'i sıfırlanmazsa `esqa cat` çalışır ve ajan başlamaz.
* PR yapılarında `CHANGE_TARGET` hedef dalı verir; şablon hedef dalı ve tam geçmişi çeker.
* Kapı sonucu iş durumunu belirler; JUnit raporu test sonuçlarında görünür. Warnings NG eklentisi varsa SARIF
  `recordIssues` ile görselleştirilebilir.

---

## 7. Diğer CI sistemleri (Azure Pipelines, Bitbucket, Buildkite ...)

Konteyner işi desteklemeyen veya farklı davranan sistemlerde imajı `docker run` ile çağırmak en taşınabilir yoldur:

```bash
docker run --rm -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" -e HOME=/tmp -e TF_BUILD -e SYSTEM_PULLREQUEST_TARGETBRANCH -e BUILD_SOURCEBRANCHNAME -e BUILD_SOURCEVERSION registry.example.com/tools/esqa:1.0.0 ci . --out esqa-reports
```

* Sağlayıcı algılaması için ilgili ortam değişkenlerini (`-e`) konteynere geçirin (yukarıda Azure örneği).
* `--user "$(id -u):$(id -g)"` raporların CI kullanıcısına ait olmasını sağlar; `HOME=/tmp` git yapılandırması için
  yazılabilir bir ev dizini verir.
* Bu sağlayıcılarda yorum yayınlama yoktur: SARIF'i (Azure DevOps *Scans* sekmesi) ve JUnit'i (*Tests*)
  yayınlayın; Markdown özeti (`esqa.md`) bir sonraki adımda istenen kanala gönderilebilir.

---

## 8. Merkezi sunucu entegrasyonu

### 8.1 CI'dan yükleme

`ESQA_URL` ve `ESQA_TOKEN` tanımlıysa `esqa ci` sonucu `POST /api/runs/import` ile yükler. Proje sunucuda yoksa
oluşturulur (kimlik: `--project` veya `esqa.yml` → `name`). Yüklenen analizler commit/dal/tetikleyici (`ci`)
bilgisiyle geçmişte, trendde ve karşılaştırmada görünür; triage kararları sunucuda verilir ve sonraki CI
analizlerinde aynı parmak iziyle uygulanır (sunucu `branch:` baseline'ı için `--server`).

### 8.2 Webhook ile sunucuda analiz

1. Arayüzde projeyi git URL'siyle ekleyin (*Projeler → Yeni proje*). Sunucu depoyu `ESQA_WORKSPACE` altına klonlar.
   Özel depolar için sunucu kullanıcısına **salt okunur** bir dağıtım anahtarı (deploy key) veya belirteç verin.
2. *Ayarlar* sayfasındaki **Webhook URL**'sini kopyalayın.
3. **GitHub:** *Settings → Webhooks → Add webhook* · Payload URL = webhook URL · Content type `application/json` ·
   Secret = URL'nin son bölümündeki anahtar · olaylar: *Pushes*, *Pull requests*. İmza (HMAC-SHA256) doğrulanır.
4. **GitLab:** *Settings → Webhooks* · URL = webhook URL · Secret token = aynı anahtar · tetikleyiciler: *Push events*,
   *Merge request events*.
5. Push olayında ilgili commit, MR/PR olayında kaynak dal analiz edilir (baseline `git:origin/<hedef>`). Silinen
   dallar ve kapatılan MR'lar yok sayılır.

> **Güvenlik:** webhook ile tetiklenen analizlerde `build.command` varsayılan olarak çalışmaz
> (`ESQA_BUILD_POLICY=manual`); ayrıntı [02-kurulum.md §6](02-kurulum.md) ve [04-teknik-mimari.md §10](04-teknik-mimari.md).

---

## 9. Geliştirici makinesinde git kancaları

```bash
esqa install-hook --type post-commit    # her commit arka planda analiz edilir (.esqa/last-hook.log)
```

```bash
esqa install-hook --type pre-push       # upstream'e göre kapı başarısızsa push engellenir
```

`pre-push` kancası `git:@{u}` (upstream dalın merge-base'i) ile karşılaştırır; böylece geliştirici, CI'a ulaşmadan
yeni kritik/yüksek bulguları görür. Acil durumda `git push --no-verify` ile atlanabilir – CI kapısı yine uygulanır.

---

## 10. Performans

* Baseline önbelleği (`.esqa/baselines/`) MR başına süreyi yaklaşık yarıya indirir; CI önbelleğine alın.
* `compile_commands.json` sağlayın: araçlar doğru include/define ile çalışır, derleme hataları ve yanlış pozitifler
  azalır.
* `-j <n>` paralelliği varsayılan olarak çekirdek sayısıdır; paylaşılan runner'larda sınırlayın.
* En pahalı analizörler genellikle `clang_tidy`, `gcc_analyzer` ve büyük projelerde `cppcheck --check-level=exhaustive`
  tür. Hızlı MR kontrolü + gece tam analiz ayrımı için iki iş tanımlayıp ilkinde `--skip` kullanın.

---

## 11. Sorun giderme

| Belirti | Neden / çözüm |
|---|---|
| `baseline git referansı bulunamadı` | Sığ klon. `fetch-depth: 0` / `GIT_DEPTH: "0"` / `git fetch --unshallow`. |
| `dubious ownership in repository` | Konteyner kullanıcısı depo sahibinden farklı: `git config --global --add safe.directory "$PWD"` (şablonlarda var; imajda `safe.directory '*'` tanımlı). |
| GitLab işi `esqa: error: argument cmd: invalid choice` | `image.entrypoint: [""]` eksik. |
| Jenkins ajanı başlamıyor / `invalid choice: 'cat'` | Docker ajanı `args '--entrypoint='` eksik. |
| GitHub konteyner işinde `Permission denied` | `container.options: --user 0` eksik. |
| Çıkış kodu 2, araç tablosunda "araç yok" | İmaj yerine yerel kurulum kullanılıyorsa eksik araçları kurun (`esqa doctor`). |
| Her MR'da tüm bulgular "yeni" | Baseline `none`/`auto` ile geçmiş yok: MR hattında hedef dalın erişilebilir olduğundan emin olun. |
| PR yorumu yazılmıyor | `GITHUB_TOKEN`/`ESQA_GITLAB_TOKEN` izni; fork PR'larında beklenen davranış. |
