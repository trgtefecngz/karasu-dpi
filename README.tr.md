# Karasu DPI: nasıl denenir?

Discord gibi engelli siteleri açmaya yarayan küçük bir Windows uygulaması. VPN değildir: internetin başka bir sunucudan geçmez, IP adresin değişmez.

**26.12.1 deneme sürümü.** Türkiye'deki sağlayıcılardan alacağımız sonuçlarla uygulamayı geliştireceğiz. Sürüm numarası yıl, ay ve o ayın sürüm sırasından oluşur.

## Kullanım
1. VPN'i ve benzer araçları (GoodbyeDPI, Zapret, Meto-Dpi gibi) kapat.
2. `karasu-dpi.exe` dosyasını aç, yönetici iznine "Evet" de. Windows "bilinmeyen yayıncı" uyarısı gösterebilir, çünkü uygulama imzalı değil.
3. Saatin yanındaki kalkan simgesine tıkla, **Connect**'e bas. Simgeyi göremezsen **^** okuna bak.
4. **Connected** yazınca Discord'u ya da discord.com'u aç. Açıksa önce tamamen kapatıp yeniden başlat.

Yöntem aramak bir iki dakika sürebilir. Listen büyükse bu süre uzayabilir.

## Siteler
**My sites** bölümünde uygulamanın açtığı siteler durur. Discord, Roblox, Wattpad, Pastebin, Bitly ve archive.today hazır gelir.
- **Eklemek için** adresi yaz (örneğin `site.com`), **Add** de. İstediğin kadar site ekleyebilirsin. Sitenin bilinen diğer adresleri de eklenir. Karta tıklarsan adresleri görür, istemediğini kapatırsın.
- **İşine yaramayanı** **Remove** ile çıkar. Uygulama, listendeki sitelerin en çoğunu açan yöntemi seçer.
- Bağlanınca her sitenin altında sonucu görürsün. **Opened by the app** yöntemin işe yaradığını, **Opens without DPI method** DPI yöntemine gerek kalmadığını gösterir. Secure DNS ikinci durumda da etkili olabilir. **Could not open** yöntemle açılamayan, **Only some check addresses open** kısmen açılan, **No verdict from the check** bağlantısı değerlendirilemeyen siteyi gösterir.

## Bize ne göndermelisin?
- İnternet sağlayıcın ve ev interneti mi, mobil mi olduğu
- Discord açıldı mı, sesli sohbet çalıştı mı
- Listendeki hangi siteler açıldı, hangileri açılmadı
- Normal sitelerde bozulma oldu mu
- **Diagnostics report** düğmesinin hazırladığı dosya. İşe yaramasa da gönder, hatta asıl o zaman gönder. Dosyada IP adresin ve bilgisayar adın gizlenir; sağlayıcının adı ve hangi yöntemlerin çalıştığı yazar. Senin eklediğin siteler adıyla değil, "own site 1" diye geçer.

## Sorun olursa
- **Could not start:** Paneldeki açıklamayı oku. Antivirüs engellediyse izin ver, sonra **Try again** de.
- **Not getting through:** Uygulama kendiliğinden denemeye devam eder. Olmuyorsa raporu gönder.
- **Her şeyi geri almak için:** Simgeye sağ tıkla, **Exit** de. İnternetin eski hâline döner. **Start with Windows** açıksa önce onu kapat, yoksa bilgisayar açılınca yeniden başlar.
- **Yeni sürüme geçmek için:** Önce **Exit** de, sonra yeni dosyayı aç.
