# CFH DIGITAL POS 2

Aplikasi kasir multi-cabang berbasis Cloudflare Workers + D1.

## Fitur awal
- Peran Owner, Admin, Kepala Cabang, dan Kasir.
- Data cabang dibatasi di sisi API berdasarkan peran.
- Setup akun Owner pertama kali dari halaman aplikasi.
- Produk, stok, pembayaran, kembalian, riwayat transaksi.
- Dashboard penjualan dan estimasi laba kotor.
- Log aktivitas login, pembuatan akun, produk, cabang, dan checkout.
- Tampilan responsif untuk desktop dan Android browser.

## Deploy Cloudflare
1. Buat database D1 bernama `cfh-digital-pos-2-db` pada akun Cloudflare yang benar.
2. Salin Database ID D1 ke `database_id` pada `wrangler.toml`, ganti teks `GANTI_DENGAN_DATABASE_ID_D1`.
3. Di Cloudflare Workers & Pages, pilih Create > Connect to Git, lalu pilih repository `cfhdigitalind/cfh-digital-pos-2`.
4. Build command kosong; deploy command `npx wrangler deploy`; root directory `/`.
5. Pastikan binding D1 bernama `DB` mengarah ke database yang sama. Konfigurasi Wrangler di repository juga mendefinisikan binding ini.
6. Deploy. Buka URL Worker; aplikasi akan meminta pembuatan akun Owner pertama.

Schema D1 dibuat otomatis oleh Worker saat API pertama kali dipanggil. File `schema.sql` juga disediakan untuk referensi/manual setup.

## Deploy otomatis
Repository ini disiapkan untuk Cloudflare Workers Builds (integrasi Git langsung). Setelah repository terhubung ke Worker dan branch produksi `main` dipilih, setiap commit/push ke `main` akan memulai build dan deploy otomatis. Pantau hasilnya di Cloudflare > Worker > Deployments > View build history.

## Catatan keamanan
- Gunakan kata sandi kuat minimal 8 karakter.
- Jangan membagikan akun Owner.
- Admin dan Kepala Cabang dibatasi sesuai cabang di API; Kasir hanya dapat melakukan transaksi dan melihat produk/riwayat cabangnya.
- Sebelum dipakai untuk operasional nyata, lakukan pengujian, backup D1, dan konfigurasi domain/HTTPS.
