# esqa – Claude Code çalışma rehberi

esqa, C/C++ gömülü firmware için kod kalitesi, mimari, bellek ve güvenlik analizi platformudur. Analiz motoru ve
REST API Python/FastAPI (`backend/`), web arayüzü React/Vite (`frontend/`). Görev tanımı ve teslimatlar `README.md`
ve `docs/` altındadır; mimari kararlar için önce `docs/04-teknik-mimari.md` okunmalıdır.

## Dizinler

| Yol | İçerik |
|---|---|
| `backend/esqa/analyzers/` | Analizör eklentileri (her biri `@register` ile kaydolur, `load_builtin.py` listesinde) |
| `backend/esqa/core/` | Proje modeli, kod modeli (libclang), include erişilebilirliği, son işleme, git |
| `backend/esqa/pipeline.py`, `service.py` | Planlama, paralel yürütme, baseline, kalite kapısı |
| `backend/esqa/knowledge.py`, `standards/` | Kural → CWE/CERT/MISRA bilgi tabanı, standart uyumluluk eşlemesi |
| `backend/esqa/api/`, `storage/` | REST API, iş kuyruğu, SQLite/PostgreSQL |
| `backend/esqa/reporting/` | JSON, SARIF, HTML/PDF, CycloneDX, JUnit, GitLab, Markdown |
| `frontend/src/` | Arayüz; `npm run build` çıktısı `backend/esqa/web/` (git'e girmez) |
| `samples/demo-firmware/` | Kasıtlı hatalı STM32F7 örnek proje; beklenen hatalar `expected_findings.yaml` |
| `docs/` | Türkçe belgeler: standartlar, kurulum, kullanım, teknik mimari, CI/CD, gerçek proje değerlendirmesi |
| `examples/` | Gerçek açık kaynak projeler için yapılandırma betikleri ve özet sonuçlar (kaynak kod yok) |

## Komutlar

```bash
pip install -e "backend[dev,pdf]"        # Python >= 3.10
esqa doctor                               # harici araçlar: cppcheck, clang-tidy, gcc, arm-none-eabi-gcc, semgrep, gitleaks
cd backend && ruff check . && pytest      # hızlı testler
cd backend && pytest --run-slow           # araç zinciriyle tam paket (doğruluk regresyonu dahil)
esqa evaluate samples/demo-firmware --out /tmp/accuracy.md --min-recall 100
cd frontend && npm ci && npm run typecheck && npm run build
docker compose up -d --build              # sunucu + arayüz: http://localhost:8000
```

Araç zinciri kurulumu `.github/workflows/ci.yml` içindeki `accuracy` işinde birebir yazılıdır (semgrep 1.188.0,
gitleaks 8.21.2 sağlama toplamıyla).

## Değişmez kurallar

* **Doğruluk geri gitmez.** Her değişiklikten sonra `pytest --run-slow` ve `esqa evaluate … --min-recall 100`
  geçmelidir. Örnek projedeki beklenen hataların hepsi bulunmalıdır.
* **Yanlış pozitif düzeltmesi kanıtla yapılır.** Bir kalıbı bastırmadan önce gerçek kodda neden yanlış olduğu
  gösterilir, bunu kanıtlayan bir test eklenir ve gerekirse `docs/03` §8.5'e yazılır. Gerçek bulguları gizleyen
  genel filtre eklenmez.
* **Parmak izi kararlıdır.** `core/postprocess._fp_base` biçimi değişirse kayıtlı baseline'larla eşleşme bozulur.
  Değiştirmek gerekiyorsa geriye dönük eşleşme (`alt_fingerprints`) sağlanır.
* **Analiz edilen depo güvenilmezdir.** `esqa.yml` ve `compile_commands.json` içinden gelen araç argümanları
  `core/argpolicy.py` izin listesinden geçer. `esqa.yml`'den okunan dosyalar (ör. `sarif_import.options.files`)
  proje kökü dışına çıkamaz.
* **Analiz sırasında ağ yok.** Harici araçlar `core/utils.run_cmd` ile çalıştırılır (güncelleme kontrolü ve telemetri
  kapalı). Yeni bir dış araç da bu yoldan çağrılır.
* **Uyumluluk iddia edilmez.** Otomatik sonuçlar standart uyumluluğunu kanıtlamaz. Arayüz, rapor ve belgelerdeki
  "manuel inceleme gerekir" ayrımı korunur.
* **Dil.** Belgeler, arayüz metinleri ve kullanıcıya gösterilen notlar Türkçe; kod, kod yorumları ve commit mesajları
  İngilizce.
* **Yeni analizör eklerken** şu adımlar izlenir: `analyzers/` altında modül, `load_builtin.BUILTIN_MODULES`,
  `config._default_analyzers`, test, `docs/03` §4 tablosu, `docs/04` §3.3 tablosu.
* **Gerçek projeler** (Crazyflie, Klipper, AWDTMS …) depo dışındaki geçici bir dizine indirilir. Kaynak kodları
  depoya girmez; `examples/` altında yalnız yapılandırma betikleri ve özet sayılar tutulur. İndirilen kod
  kullanıcının onayı olmadan derlenmez ve çalıştırılmaz.
* **Bu depo herkese açıktır.** Kuruma ait kod, dosya yolu, bulgu ayrıntısı, kimlik bilgisi ya da kişisel veri
  commit edilmez. AWDTMS sonuçları depoya yalnız kullanıcı onaylarsa ve anonimleştirilmiş özet olarak girer.

## Açık işler

1. **AWDTMS üzerinde gerçek analiz** (görev teslimatı 11). Rehber `docs/06` Kısım A'dadır. Kaynak kodun yolunu
   ve neyin paylaşılabileceğini kullanıcıya sorun.
2. **Crazyflie'nin derlemeli analizi:** RAM/Flash ve tam stack analizi için kullanıcı onayı gerekir. Mevcut sonuçlar
   derlemesizdir (`docs/06` Kısım B, `examples/crazyflie/`).
3. **Lisans kararı:** MIT şu an yer tutucudur (`backend/pyproject.toml`, `README.md`, Dockerfile etiketi).
4. GitHub Actions sonuçları takip edilmeli; kırmızı bir iş varsa önce o düzeltilmelidir.
