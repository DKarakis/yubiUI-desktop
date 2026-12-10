# macOS kalan işler

2026-12-10 itibarıyla tamamlananlar:

- Menü çubuğunda cihaz durumu ve hızlı TOTP erişimi, favoriler, `⌘K` paleti ve süreli pano temizliği.
- Secret, hesap adı ve ham hata içermeyen işlem geçmişi; kimliksiz JSON tanılama.
- Cihaz değişimi ve yenileme hatasında bayat OTP/Advanced/PIV durumuyla yazmayı engelleme.
- PIV anahtar/sertifika doluluk kontrolü ve yalnızca yeni üretilen anahtar/sertifikayı geri alan hata temizliği.
- FIDO2 SSH için seçili cihaz kontrolleri, güvenli dosya yayınlama ve PIN'i askpass dosya tanıtıcısıyla aktarma.
- Reddedilen macOS USB HID erişiminde Girdi İzleme açıklaması ve kullanıcı onaylı ayar bağlantısı.
- Kapanış ve `launchctl` işlemlerinde GUI thread'ini bloklamayan asenkron akış.
- Kullanılmayan Qt modüllerini ve eklentilerini bağımlılık zincirine göre paket dışında bırakma.
- Qt/PySide6, yubikit Python/native, cryptography native ve diğer bağımlılıkların lisans metinlerini ve Qt SBOM'larını pakete ekleme; uygulama içi lisans görüntüleyici.
- yubikit macOS wheel'inin CI artifact'ıyla aynı SHA-256 değerini taşıdığını doğrulama ve native lisans envanterini eşleşen kaynak revizyonundan üretme.
- Açık kaynak kapsamını yalnızca masaüstü uygulamasıyla sınırlama; yerel companion dosyalarını git takibinden çıkarma.
- Aynı Developer ID ile yeniden derlemede imza gereksinimini koruma; TCC sıfırlamadan OTP 5.8.0 ve FIDO2 PIN durumunu canlı okuma.
- İmzalı DMG için `hdiutil verify` ve paket içindeki sembolik bağlantı/lisans kontrollerini geçme.
- İki YubiKey'i sırayla tanıyan salt okunur kurtarma sihirbazı; model/firmware, uygulama, OATH sayımı, PIV doluluğu ve FIDO2 PIN durumu karşılaştırması. Hesap adı, seri numarası veya secret içermeyen, bellek içi kurtarma planı.
- Aynı reader/HID yoluna sahip iki cihazın yanlışlıkla aynı kabul edilmesini önleme: seri numarasından türetilmiş ortak fingerprint ve seri yoksa belirsiz eşleşmeyi reddetme. İki gerçek cihazla sihirbazın uçtan uca karşılaştırması ve kurtarma planı doğrulandı.

Yayın için kullanıcı kararı gerekenler:

- Yerel masaüstü geçmişini GitHub'a force-push etme ve private depoyu public yapma. Force-push/public görünürlük için ayrı onay gerekir.
- GitHub güvenlik bildirimi ve branch koruma ayarlarını yayın sırasında gözden geçirme.
- Genel ikili dağıtım için `NOTARY_PROFILE` sağlama ve Apple'a notarization yüklemesine ayrı açık onay verme. Yerel Developer ID imzalama için onay vardır; Apple'a yükleme yapılmaz.

Kullanıcı ortamında manuel doğrulama:


- Gerçek LaunchAgent açma/kapama ve kullanıcı oturumunu yeniden açarak başlangıç davranışı. Otomatik testler izole dizin ve sahte runner kullanır; gerçek başlangıç tercihi değiştirilmez.

Ayrı test YubiKey'i ve recovery gerektirenler:

- Varsayılan PIV PIN/PUK/yönetim anahtarını değiştirmeden önce yeni değerlerin güvenli kaydı ve recovery planı. Değerler loglanmaz veya sohbete yazılmaz.
- Dokunmalı OATH kod üretimi; mevcut gerçek hesap dokunma gerektirmediğinden canlı test edilmedi.
- Cihaza yazan OATH/OTP/FIDO2/PIV/OpenPGP/capability akışları. Kullanıcının tek ve gerçek anahtarında otomatik yazma testi yapılmaz.
- FIDO2 SSH anahtarının geçici dosyaya üretilmesi ve test sunucusunda kimlik doğrulaması.
- Dolu PIV sertifika ve OpenPGP kullanıcı anahtarı detayları ve kullanım davranışları.

Güvenlik sınırı: Cihazda üretilen private key'ler ve passkey'ler dışa aktarılamaz. Yedekleme yönlendirmeleri ikinci bir güvenlik anahtarını servis hesabına kaydetmeyi önermelidir.
