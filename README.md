# DACWEB

DACWEB kişisel yazılım stüdyosu sitesi. React, TypeScript, Vite ve Tailwind CSS ile hazırlanmıştır.

## Geliştirme

```bash
npm install
npm run dev
```

## Üretim derlemesi

```bash
npm run build
npm run preview
```

Vite çıktısı `dist/` klasörüne üretilir. Vercel yapılandırması depoda hazırdır; projeyi Vercel'e bağlayıp dağıtım yapabilirsiniz.

## API Platformı

API altyapısı, endpoint listesi, Supabase kurulumu ve güvenlik modeli için [`docs/API_PLATFORM.md`](docs/API_PLATFORM.md) dosyasına bakın. İlk kurulum SQL'i [`supabase/setup.sql`](supabase/setup.sql) içindedir.

## Görseller

Site görselleri `assets/` klasöründedir ve uygulama tarafından kök URL üzerinden çağrılır.

## İletişim

İletişim formu sunucuya kayıt yaptığını iddia etmez. Kullanıcının varsayılan e-posta uygulamasını açarak mesajı `merhaba@dacweb.tr` adresine hazırlar. Sunucu taraflı kayıt için ayrıca bir e-posta/iletişim servisi bağlanmalıdır.
