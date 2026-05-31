import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

def generate_key(password: str) -> bytes:
    """
    Mengubah password string dari user menjadi kunci 256-bit (32 byte)
    menggunakan fungsi hash SHA-256 agar standar keamanan AES-256 terpenuhi.
    """
    return hashlib.sha256(password.encode('utf-8')).digest()

def encrypt_file(input_filepath: str, output_filepath: str, password: str):
    """
    Mengenkripsi file DOCX menggunakan AES-256 mode CBC + PKCS7 Padding.
    """
    if not os.path.exists(input_filepath):
        print(f"[ERROR] File '{input_filepath}' tidak ditemukan.")
        return

    # 1. Generate kunci dari password
    key = generate_key(password)
    
    # 2. Baca data biner asli dari file DOCX
    with open(input_filepath, 'rb') as f:
        plaintext_data = f.read()
    
    # 3. Buat objek cipher AES baru dengan mode CBC
    # (Perbaikan pemanggilan objek AES langsung dari library)
    cipher = AES.new(key, AES.MODE_CBC)
    iv = cipher.iv
    
    # 4. Berikan padding PKCS7 agar ukuran data kelipatan 16 byte
    padded_data = pad(plaintext_data, AES.block_size)
    
    # 5. Proses enkripsi
    ciphertext_data = cipher.encrypt(padded_data)
    
    # 6. Simpan IV di 16 byte pertama, diikuti oleh ciphertext
    with open(output_filepath, 'wb') as f:
        f.write(iv)
        f.write(ciphertext_data)
        
    print(f"\n[SUKSES] Enkripsi Berhasil!")
    print(f"-> File Asli: {input_filepath}")
    print(f"-> File Terenkripsi: {output_filepath}")

def decrypt_file(input_filepath: str, output_filepath: str, password: str):
    """
    Mendekripsi file biner AES-256 CBC kembali menjadi file DOCX asli.
    """
    if not os.path.exists(input_filepath):
        print(f"[ERROR] File '{input_filepath}' tidak ditemukan.")
        return

    # 1. Generate kunci dari password
    key = generate_key(password)
    
    # 2. Baca isi file yang terenkripsi
    with open(input_filepath, 'rb') as f:
        file_content = f.read()
    
    # 3. Pisahkan 16 byte pertama sebagai IV, sisanya adalah Ciphertext
    if len(file_content) < 16:
        print("[ERROR] File terenkripsi rusak atau terlalu kecil.")
        return
        
    iv = file_content[:16]
    ciphertext_data = file_content[16:]
    
    try:
        # 4. Inisialisasi cipher AES untuk dekripsi dengan Key dan IV yang sama
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        # 5. Jalankan proses dekripsi
        decrypted_padded_data = cipher.decrypt(ciphertext_data)
        
        # 6. Lepaskan padding PKCS7 untuk mengembalikan ukuran file asli
        original_data = unpad(decrypted_padded_data, AES.block_size)
        
        # 7. Simpan kembali sebagai file DOCX yang bisa dibuka
        with open(output_filepath, 'wb') as f:
            f.write(original_data)
            
        print(f"\n[SUKSES] Dekripsi Berhasil!")
        print(f"-> File Terenkripsi: {input_filepath}")
        print(f"-> File Hasil Dekripsi: {output_filepath}")
        
    except (ValueError, KeyError):
        print("\n[GAGAL] Dekripsi Gagal! Password salah atau file telah dimodifikasi/rusak.")

# --- Menu Interaktif Utama ---
if __name__ == "__main__":
    while True:
        print("\n" + "="*40)
        print("   APLIKASI ENKRIPSI FILE DOCX (AES-256)   ")
        print("="*40)
        print("1. Enkripsi File (.docx -> .enc)")
        print("2. Dekripsi File (.enc -> .docx)")
        print("3. Keluar")
        
        pilihan = input("Pilih menu (1/2/3): ").strip()
        
        if pilihan == '1':
            file_asal = input("Masukkan nama/path file DOCX asli (misal: dokumen.docx): ")
            file_tujuan = input("Masukkan nama file hasil enkripsi (misal: dokumen.docx.enc): ")
            password = input("Masukkan password pengunci: ")
            encrypt_file(file_asal, file_tujuan, password)
            
        elif pilihan == '2':
            file_asal = input("Masukkan nama/path file terenkripsi (misal: dokumen.docx.enc): ")
            file_tujuan = input("Masukkan nama file hasil dekripsi (misal: dokumen_pulih.docx): ")
            password = input("Masukkan password pembuka: ")
            decrypt_file(file_asal, file_tujuan, password)
            
        elif pilihan == '3':
            print("Terima kasih! Program selesai.")
            break
        else:
            print("[Peringatan] Pilihan tidak valid, silakan coba lagi.")