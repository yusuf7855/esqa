/**
 * What every analyzer does and why it exists, in the words of the user guide (docs/03 §4).
 * Shown in the live progress panel and on the help panels; keep the two in step.
 */
export interface AnalyzerInfo {
  title: string;
  what: string;
  why: string;
}

export const ANALYZERS: Record<string, AnalyzerInfo> = {
  build: {
    title: "Derleme",
    what: "esqa.yml'deki build.command ile projeyi derler; ELF ve map dosyasını üretir.",
    why: "RAM/Flash doluluğu ve stack derinliği ancak gerçekten derlenmiş çıktıdan doğru ölçülür.",
  },
  sbom: {
    title: "Bileşen envanteri (SBOM)",
    what: "Projedeki üçüncü taraf kütüphaneleri (FreeRTOS, CMSIS, HAL, lwIP, mbedTLS…) ve sürümlerini bulur, CycloneDX SBOM üretir.",
    why: "Hangi kodun sizin, hangisinin satıcının olduğunu ayırır; bilinen açık taraması bu listeye dayanır.",
  },
  complexity: {
    title: "Karmaşıklık ölçümleri",
    what: "Her fonksiyonun döngüsel (McCabe) ve bilişsel karmaşıklığını, iç içe derinliğini, uzunluğunu ve parametre sayısını ölçer.",
    why: "Karmaşık fonksiyonlarda hata olasılığı artar ve test edilmeleri zorlaşır; MISRA ve ISO 26262 karmaşıklık sınırı ister.",
  },
  duplication: {
    title: "Kod tekrarı",
    what: "Kopyala-yapıştır kod bloklarını, değişken adları değiştirilmiş olsa bile bulur.",
    why: "Bir kopyada düzeltilen hata öbür kopyada kalır; bakım maliyetini büyütür.",
  },
  gcc: {
    title: "GCC uyarıları + GCC analizörü",
    what: "Her dosyayı projenin derleyici bayraklarıyla, geniş uyarı setiyle (-Wall -Wextra…) ve -fanalyzer ile derler.",
    why: "Derleyici, kodu en doğru anlayan araçtır; -fanalyzer çalışma yolunu izleyerek NULL, sızıntı ve çift serbest bırakma bulur.",
  },
  clang_tidy: {
    title: "clang-tidy / Clang Static Analyzer",
    what: "Kodu sembolik olarak yürütür (her dal için olası değerleri izler); bugprone ve CERT C denetimlerini çalıştırır.",
    why: "Başlatılmamış değişken, dizi sınırı aşımı, tanımsız davranış gibi hataları hata yoluyla birlikte gösterir.",
  },
  cppcheck: {
    title: "Cppcheck + MISRA C:2012",
    what: "Veri akışına dayalı hata denetimi (sınır, NULL, sızıntı, tanımsız davranış) ve MISRA eklentisiyle kural denetimi.",
    why: "Farklı bir yöntemle ikinci görüş verir; MISRA, otomotiv ve havacılıkta istenen kodlama standardıdır.",
  },
  semgrep: {
    title: "Semgrep (gömülü güvenlik kuralları)",
    what: "Desen ve veri akışı kurallarıyla, doğrulanmadan kullanılan protokol alanlarını, biçim dizgisi açıklarını ve zayıf kriptoyu arar.",
    why: "Dışarıdan gelen veri (UART, CAN, telsiz) denetlenmeden kullanılırsa uzaktan saldırıya açık kapı olur.",
  },
  insecure_api: {
    title: "Güvensiz C fonksiyonları",
    what: "gets, strcpy, sprintf, rand, atoi, system gibi doğası gereği tehlikeli fonksiyon çağrılarını bulur.",
    why: "Bu fonksiyonlar uzunluk ya da hata denetimi yapmaz; taşma ve öngörülebilir rastgelelik açıklarının ana kaynağıdır.",
  },
  gitleaks: {
    title: "Gömülü gizli bilgiler",
    what: "Kodda yazılı şifre, API anahtarı, özel anahtar ve erişim jetonlarını arar.",
    why: "Firmware'den çıkarılan bir anahtar tüm cihaz filosunu tehlikeye atar; anahtarlar koda değil güvenli depoya ait.",
  },
  dependency_vulns: {
    title: "Bilinen açık (CVE) taraması",
    what: "SBOM'daki bileşen sürümlerini çevrim dışı CVE veritabanıyla karşılaştırır.",
    why: "Kendi kodunuz temiz olsa bile eski bir FreeRTOS ya da mbedTLS sürümü bilinen bir açığı cihaza taşır.",
  },
  architecture: {
    title: "Mimari analiz",
    what: "Çağrı grafiğini, modül bağımlılıklarını, döngüsel bağımlılıkları, özyinelemeyi, kullanılmayan fonksiyonları ve global değişkenleri çıkarır.",
    why: "Döngüsel bağımlılık ve özyineleme stack'i öngörülemez yapar; kullanılmayan kod gereksiz Flash ve test yükü getirir.",
  },
  concurrency: {
    title: "Eşzamanlılık (yarış) analizi",
    what: "Kesmeler (ISR) ve RTOS görevleri arasında korumasız paylaşılan verileri, eksik volatile'ı ve ISR'den güvensiz API çağrılarını bulur.",
    why: "Yarış hataları nadiren ve rastgele ortaya çıkar; testte görülmez, sahada cihazı kilitler. Statik analiz en ucuz yakalama yoludur.",
  },
  freertos: {
    title: "FreeRTOS görev ve çekirdek analizi",
    what: "Görev stack boyutlarını en kötü durum stack hesabıyla karşılaştırır; FreeRTOSConfig.h güvenlik ayarlarını ve heap bütçesini denetler.",
    why: "Küçük ayrılmış bir görev stack'i sessizce komşu belleği ezer; configASSERT ve taşma kancası kapalıysa hata hiç fark edilmez.",
  },
  memory: {
    title: "RAM / Flash kullanımı",
    what: "ELF ve map dosyasından bölge doluluğunu, bölüm dağılımını, modül ve sembol başına bellek kullanımını çıkarır.",
    why: "RAM dolmaya yaklaştıkça stack ve heap için pay kalmaz; yeni özellik eklemeden önce sınırı bilmek gerekir.",
  },
  stack: {
    title: "Statik stack analizi",
    what: "Her fonksiyonun çerçeve boyutunu ve en kötü çağrı zincirindeki toplam stack derinliğini hesaplar.",
    why: "Stack taşması gömülü sistemde en sık görülen ve en zor bulunan çökme nedenidir; MMU olmadığı için sessizce veri bozar.",
  },
  sarif_import: {
    title: "Harici SARIF sonuçları",
    what: "CodeQL ve SARIF 2.1.0 üreten diğer araçların sonuçlarını esqa bulgularıyla birleştirir.",
    why: "Kurumda başka bir araç kullanılıyorsa sonuçları tek yerde, aynı triage ve kapı kurallarıyla izlenir.",
  },
};

export function analyzerTitle(name: string, fallback?: string): string {
  return ANALYZERS[name]?.title ?? fallback ?? name;
}
