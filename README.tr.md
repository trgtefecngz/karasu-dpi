# Karasu DPI: Türkçe kullanım

Discord gibi engelli siteleri açmaya yarayan küçük bir Windows uygulaması. VPN değildir: internetin başka bir sunucudan geçmez, IP adresin değişmez.

**[Son sürümü indir](../../releases/latest)** · [English](README.md)

**Güncel sürüm: 26.12.3.** Engel aşma yöntemleri 26.12.2 ile aynı; o sürümde Türk Telekom ve Superonline'dan gelen ilk saha raporlarında denenen engelli adreslerin hepsi açıldı. 26.12.3'ün kurulumu, 26.12.2'den güncellenmesi ve bağlanması engelsiz bir internette denendi, Türkiye'den bu sürüm için rapor bekliyoruz. Sonuçlar sağlayıcıya, ağa ve siteye göre değişebilir. Sürüm numarası yıl, ay ve o ayın sürüm sırasından oluşur.

**En güncel güvenlik için her zaman son sürümü kullan.** Güvenlik ve hata düzeltmeleri yalnızca yeni sürümde çıkar, eski sürümler güncellenmez.

## 26.12.3'te yeni
- **Gerçek kurulum:** Tek dosya kurar, günceller, onarır ve kaldırır. Ayarların kalır.
- **Daha iyi DNS seçimi:** Secure DNS **Auto**'dayken üç sağlayıcı karşılaştırılır, sitelerinden daha çoğunu açan seçilir.
- **İnternet gidip gelince ya da bilgisayar uykudan dönünce** uygulama bekler ve kendisi devam eder.
- **Apply:** Bağlıyken yaptığın değişiklikler birikir, hepsi tek seferde uygulanır.
- **İnternet kontrolü:** Test, sorunun engelden mi yoksa internetinden mi geldiğini de söyler.
- **Güvenlik düzeltmeleri:** Başka programların uygulamanın yönetici iznini kullanmasına yol açabilecek açıklar kapatıldı.

## Kullanım
1. [Son sürümün](../../releases/latest) sayfasından kurulum dosyasını (`karasu-dpi-<sürüm>-setup.exe`) indir. VPN'i ve benzer araçları kapat.
2. Dosyayı aç, yönetici iznine "Evet" de, **Install**'a bas. Windows "bilinmeyen yayıncı" uyarısı gösterebilir, çünkü dosya imzalı değil. Bitince **Open Karasu DPI**'ye bas; sonraki seferlerde Başlat menüsünden açarsın.
3. Saatin yanındaki kalkan simgesine tıkla, **Connect**'e bas. Simgeyi göremezsen **^** okuna bak.
4. **Connected** yazınca Discord'u ya da discord.com'u aç. Açıksa önce tamamen kapatıp yeniden başlat.

Yöntem aramak bir iki dakika sürebilir. Listen büyükse bu süre uzayabilir.

Küçük panelde bağlantı durumu ve hızlı seçimler vardır. **Advanced** dört sayfa açar: **Sites**, **Network**, **Test** ve **Settings**.

## Siteler
**Sites** sayfasında uygulamanın açtığı siteler durur. Discord, Roblox, Wattpad, Pastebin, Bitly ve archive.today hazır gelir.
- **Eklemek için** yeşil **+** düğmesine bas, adresi (`site.com`) ya da bilinen adını (`Twitch`) yaz. İstediğin kadar site ekleyebilirsin.
- **Siteye tıklarsan** adreslerini görürsün. Fareyi bir adresin üzerine getirince açma kapama tuşu çıkar. **Edit** ile adres ekleyebilir ya da silebilirsin; sildiğin hazır adresleri aynı yerdeki **Restore** geri getirir. **Discover** siteye ait olabilecek başka adresler arar. Bulunanlar sen yeşil **+** ile onaylamadan kullanılmaz.
- **İşine yaramayanı** kırmızı **−** ile çıkar. Yanlışlıkla silersen birkaç saniye içinde **Undo** de. Uygulama, listendeki sitelerin en çoğunu açan yöntemi seçer.
- Bağlanınca her sitenin sonucunu görürsün: **Reachable** açılıyor, **Not opened** yöntem açamadı, **Partly open** bir kısmı açılıyor, **No answer** siteye ulaşılamadı, **Idle** kapalı.
- Bağlıyken bir siteyi açıp kapatmak ya da çıkarmak **Apply**'a basınca uygulanır; yeni eklenen adresler hemen kullanılır.

## Profiller
**Network** sayfasında ev, mobil gibi ağlar için ayrı ayar saklayabilirsin. **Manage** altında ad yazıp yeşil **+** ile oluştur; ayarları değiştirince **Save** de. **Follow the network** açıkken uygulama, bir ağda seçtiğin profile o ağa dönünce kendisi geçer.

## Ağ ayarları

- **DPI method:** Auto, normal bağlantıları koruyarak listedeki sitelerin en çoğunu açan yöntemi arar. İstersen bir yöntem seçebilirsin.
- **Secure DNS:** Auto önce çalışan bir sağlayıcıyla hemen bağlanır, sonra arka planda Cloudflare, Google ve Quad9'u karşılaştırır: sitelerinden daha çoğunu açan kazanır; eşitse adreslerine belirgin biçimde daha hızlı bağlanılan seçilir. Seçim ağa göre hatırlanır. Bu karşılaştırma için etkin sitelerinin adları üç sağlayıcıya da sorulur (yerel adlar sorulmaz). Bunu istemiyorsan bir sağlayıcıyı elle seç; o zaman karşılaştırma yapılmaz. **Custom DoH** ile kendi HTTPS adresini girebilir, **Off** ile güvenli DNS'i kapatabilirsin.
- **Targeted:** DPI işlemlerini seçtiğin sitelere odaklar. **General** daha geniş bir trafik kapsamına sahiptir ve bazı uygulamaları etkileyebilir.
- **Block QUIC:** Uygun hedeflerde QUIC bağlantı denemelerini engelleyerek tarayıcının TCP'ye geçmesini teşvik eder.

## Bağlantı testi
**Test** sayfasında **Run test** en fazla 48 etkin siteyi üç aşamada dener: uygulama olmadan, yalnızca güvenli DNS ile, DNS ve DPI yöntemiyle birlikte. Ölçüm sınırı nedeniyle denenmeyen site sayısı sonuçta belirtilir. Test sırasında bağlantı kısa süre kesilir, bitince ya da iptal edince eski hâline döner. **Copy summary** kısa bir özeti panoya kopyalar; eklediğin sitelerin adı yazmaz.

Test önce uygulama olmadan internetinin kendisine bakar ve **Your Internet** satırında sonucu yazar: **Works** (internetin sağlam), **Problem** (sorun internetinde) ya da **Not clear** (kesin değil; örneğin VPN veya başka bir DPI aracı açıkken). Hız testi yapmaz. Aynı sonuç özette ve tam raporun başında da vardır.

## Bize ne göndermelisin?
- İnternet sağlayıcın ve ev interneti mi, mobil mi olduğu
- Discord açıldı mı, sesli sohbet çalıştı mı
- Listendeki hangi siteler açıldı, hangileri açılmadı
- Normal sitelerde bozulma oldu mu
- **Test** sayfasındaki **Full diagnostics** düğmesinin hazırladığı dosya. İşe yaramasa da gönder, hatta asıl o zaman gönder. Dosyada IP adresin ve bilgisayar adın gizlenir; sağlayıcının adı ve hangi yöntemlerin çalıştığı yazar. Senin eklediğin siteler adıyla değil, "own site 1" diye geçer.

Dosyada ve kopyalanan özette bir **Report code** bulunur (örnek: `K7F3-Q2MD`). Rastgeledir, bilgisayarında bir kez üretilir ve yalnızca aynı bilgisayardan gelen raporların birbirine bağlanmasını sağlar; böylece iki raporun iki ayrı kişi sanılmaz. Donanımından, adresinden veya adından türetilmez, uygulama onu kendiliğinden hiçbir yere göndermez. Yenisini istersen `%ProgramData%\KarasuDPI\report-code.txt` dosyasını sil.

## Sorun olursa
- **Connection failed:** **Run Test** bağlantısına tıkla, sayfadaki açıklamayı oku. Antivirüs engellediyse izin ver, sonra **Retry Connect** de.
- **Not getting through:** Uygulama kendiliğinden denemeye devam eder. Olmuyorsa raporu gönder.
- **Her şeyi geri almak için:** Simgeye sağ tıkla, **Quit Karasu DPI** de. İnternetin eski hâline döner. **Start with Windows** açıksa önce onu kapat, yoksa bilgisayar açılınca yeniden başlar.
- **İnternet giderse:** Uygulama 90 saniye bekler (açılışta ve uykudan sonra 5 dakika), internet dönünce kaldığı yerden sürer. Daha uzun sürerse bağlantıyı kapatır, **Connect**'e yeniden basman gerekir.
- **Ayar değiştirince:** Bağlıyken yaptığın değişiklikler bekler. **Apply** hepsini tek yeniden bağlanmayla uygular, **Discard** geri alır.
- **Kaldırmak için:** Windows ayarlarındaki **Yüklü uygulamalar** listesinden kaldır. Uygulama açıksa kapatmanı ister, sonra kendisi devam eder. Ayarların, sen istemedikçe silinmez.
- **Yeni sürüme geçmek için:** Yeni kurulum dosyasını indirip aç; ayarların kalır. Uygulama günde bir kez GitHub'da yeni sürüm olup olmadığına bakar ve varsa haber verir; kendisi bir şey indirmez. **Settings** sayfasından kapatabilirsin.
