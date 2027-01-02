# AURA Split TR v0.1.2-beta

Deneysel beta. Masaüstü Discord'u VPN'den geçirir, diğer programlar normal bağlantınızı kullanır.

## Yenilikler

- Discord'un yeni `phoenix` sürümü ve ana klasöründeki programlar tanınıyor. Hizmet kapalıyken onlar da engelleniyor.
- Hangi programa ait olduğu bulunamayan bağlantılar artık doğrudan çıkmıyor. VPN'e gidiyor veya engelleniyor.
- Discord eski sürümünü sildiğinde ya da tek bir dosya okunamadığında bağlantı gereksiz yere kesilmiyor.
- `status`, güvenlik duvarı kurallarını Windows'tan okuyup doğruluyor.
- Program kaldırılırken hizmet durmazsa engeller yerinde kalıyor.
- İsteğe bağlı ayrı Firefox desteği eklendi ([kurulumu](RELEASE_CANDIDATE.md#isteğe-bağlı-özel-firefox-denemesi)).
- Go ve ağ kitaplıkları güncellendi.

v0.1.1-beta yayımlanmadı, [onun değişiklikleri](RELEASE_NOTES_v0.1.1-beta.md) de bu sürümde.

## Kurulum

1. `AuraSplitTR-0.1.2-beta-x64.msi` dosyasını indirip çalıştırın. Eski sürümün üstüne kurulur, ayarlarınız kalır.
2. İlk kurulumda Başlat menüsünden **AURA Split TR - Yapılandır**'ı açıp VPN'inizi seçin.
3. Discord'u sistem tepsisinden tamamen kapatıp yeniden açın.

Paket imzasız olduğu için Windows uyarı gösterebilir. Antivirüsünüz uyarırsa kurmayın ve bize bildirin, korumayı kapatmayın. İndirdiğiniz dosyayı `SHA256SUMS.txt` ile karşılaştırabilirsiniz ([nasıl yapılır](BUILD.md#verifying-a-downloaded-release)).

## Bilinen sınırlar

- Tarayıcıdaki Discord ve hizmet kapalıyken DNS tam korunmuyor.
- WSL2, ağ yazıcısı veya NAS erişimi etkilenebilir.
- Hizmet kapalıyken eklenen yeni bir Discord sürümü, hizmet açılana kadar engellenmez.
- Tek bir Windows 11 bilgisayarında denendi. `phoenix` sürümü çalışırken denenmedi, kapsamlı sızıntı testi yapılmadı.
- Anonimlik aracı değildir. VPN sağlayıcınız bağlantı bilgilerinizi görebilir.

## English

Experimental beta that routes desktop Discord through a VPN. New: covers Discord's `phoenix` client, connections without a known owner no longer go direct, fewer needless disconnects, live firewall checks in `status`, and an opt-in separate Firefox. Includes the unreleased v0.1.1-beta changes.

The package is unsigned and was tried on one Windows 11 PC. Discord in a browser, and DNS while the service is stopped, are not fully covered. WSL2 and local network access can be affected. No full leak test has been done. Never disable your antivirus to install it.
