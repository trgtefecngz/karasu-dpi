# Karasu DPI: nasıl denenir?

Discord gibi engelli siteleri açmaya yarayan küçük bir Windows uygulaması. VPN değildir: internetin başka bir sunucudan geçmez, IP adresin değişmez.

**26.12.2 deneme sürümü.** Türkiye'deki sağlayıcılardan alacağımız sonuçlarla uygulamayı geliştireceğiz. Sürüm numarası yıl, ay ve o ayın sürüm sırasından oluşur.

## Kullanım
1. VPN'i ve benzer araçları (GoodbyeDPI, Zapret, Meto-Dpi gibi) kapat.
2. `karasu-dpi.exe` dosyasını aç, yönetici iznine "Evet" de. Windows "bilinmeyen yayıncı" uyarısı gösterebilir, çünkü uygulama imzalı değil.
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
- Yaptığın değişiklikler sayfadan çıkınca uygulanır.

## Profiller
**Network** sayfasında ev, mobil gibi ağlar için ayrı ayar saklayabilirsin. **Manage** altında ad yazıp yeşil **+** ile oluştur; ayarları değiştirince **Save** de. **Follow the network** açıkken uygulama, bir ağda seçtiğin profile o ağa dönünce kendisi geçer.

## Bağlantı testi
**Test** sayfasında **Run test** aynı siteleri üç kez dener: uygulama olmadan, yalnızca güvenli DNS ile, DNS ve DPI yöntemiyle birlikte. Test sırasında bağlantı kısa süre kesilir, bitince ya da iptal edince eski hâline döner. **Copy summary** kısa bir özeti panoya kopyalar; eklediğin sitelerin adı yazmaz.

## Bize ne göndermelisin?
- İnternet sağlayıcın ve ev interneti mi, mobil mi olduğu
- Discord açıldı mı, sesli sohbet çalıştı mı
- Listendeki hangi siteler açıldı, hangileri açılmadı
- Normal sitelerde bozulma oldu mu
- **Test** sayfasındaki **Full diagnostics** düğmesinin hazırladığı dosya. İşe yaramasa da gönder, hatta asıl o zaman gönder. Dosyada IP adresin ve bilgisayar adın gizlenir; sağlayıcının adı ve hangi yöntemlerin çalıştığı yazar. Senin eklediğin siteler adıyla değil, "own site 1" diye geçer.

## Sorun olursa
- **Connection failed:** **Run Test** bağlantısına tıkla, sayfadaki açıklamayı oku. Antivirüs engellediyse izin ver, sonra **Retry Connect** de.
- **Not getting through:** Uygulama kendiliğinden denemeye devam eder. Olmuyorsa raporu gönder.
- **Her şeyi geri almak için:** Simgeye sağ tıkla, **Quit Karasu DPI** de. İnternetin eski hâline döner. **Start with Windows** açıksa önce onu kapat, yoksa bilgisayar açılınca yeniden başlar.
- **Yeni sürüme geçmek için:** Önce **Quit Karasu DPI** de, sonra yeni dosyayı aç. Uygulama günde bir kez GitHub'da yeni sürüm olup olmadığına bakar ve varsa haber verir; kendisi bir şey indirmez. **Settings** sayfasından kapatabilirsin.
