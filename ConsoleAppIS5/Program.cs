using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

class Program
{
    static void Main()
    {
        //Параметры
        string CODE = "22221210311724";
        string LAST4 = "1724";
        int LEN = 144;
        int ITER = 90000;
        string PASS = "GcmLab5_" + LAST4;
        string SALT_TEXT = "SALT_" + LAST4;
        string AAD = "MSGTYPE=PAYMENT;ACC=" + LAST4 + ";V=1";
        int AMOUNT = 1000 + (1724 % 9000);

        Console.WriteLine($"Variant: {CODE}");
        Console.WriteLine($"LEN={LEN}, ITER={ITER}, PASS={PASS}, SALT={SALT_TEXT}, AMOUNT={AMOUNT}");
        Console.WriteLine();

        //Часть 1. Подготовка сообщения
        string msgFile = $"msg_{LAST4}.txt";
        string message = $"Variant: {CODE}\nTRANSFER {AMOUNT} TO ACCOUNT {LAST4}\n";
        message = message.PadRight(LEN, 'A'); //дополняем до LEN
        File.WriteAllText(msgFile, message, Encoding.ASCII);

        //Часть 2. Получение ключа AES-256 (PBKDF2)
        byte[] passBytes = Encoding.ASCII.GetBytes(PASS);
        byte[] saltBytes = Encoding.ASCII.GetBytes(SALT_TEXT);

        byte[] aesKey;
        using (var pbkdf2 = new Rfc2898DeriveBytes(passBytes, saltBytes, ITER, HashAlgorithmName.SHA256))
        {
            aesKey = pbkdf2.GetBytes(32); // AES-256
        }
        Console.WriteLine("AES_KEY_HEX = " + ToHex(aesKey));

        //Часть 3. Nonce и AAD
        byte[] nonce;
        using (var sha = SHA256.Create())
        {
            nonce = sha.ComputeHash(Encoding.ASCII.GetBytes("NONCE_" + LAST4));
        }
        byte[] nonce12 = new byte[12];
        Array.Copy(nonce, nonce12, 12);
        Console.WriteLine("NONCE_HEX = " + ToHex(nonce12));

        string aadFile = $"aad_{LAST4}.txt";
        File.WriteAllText(aadFile, AAD, Encoding.ASCII);

        //Часть 4. Шифрование AES-256-GCM
        byte[] plain = Encoding.ASCII.GetBytes(message);
        byte[] cipher = new byte[plain.Length];
        byte[] tag = new byte[16]; //GCM tag 16 байт

        using (var aes = new AesGcm(aesKey))
        {
            aes.Encrypt(nonce12, plain, cipher, tag, Encoding.ASCII.GetBytes(AAD));
        }

        //Сохраняем контейнер
        string containerFile = $"container_{LAST4}.txt";
        File.WriteAllText(containerFile,
            $"nonce_hex={ToHex(nonce12)}\n" +
            $"tag_hex={ToHex(tag)}\n" +
            $"cipher_hex={ToHex(cipher)}");

        Console.WriteLine($"Container saved: {containerFile}");

        //Часть 6. Расшифрование
        byte[] dec = new byte[cipher.Length];
        using (var aes = new AesGcm(aesKey))
        {
            aes.Decrypt(nonce12, cipher, tag, dec, Encoding.ASCII.GetBytes(AAD));
        }
        string decrypted = Encoding.ASCII.GetString(dec);
        Console.WriteLine("Decrypted equals original: " + (decrypted == message));

        //Часть 7. Демонстрация атак
        Console.WriteLine("\n-- Атака 1: изменяем один байт в шифротексте --");
        byte[] cipherAttack = (byte[])cipher.Clone();
        cipherAttack[0] ^= 0x01; //меняем 1 байт
        try
        {
            using (var aes = new AesGcm(aesKey))
            {
                byte[] decAttack = new byte[cipherAttack.Length];
                aes.Decrypt(nonce12, cipherAttack, tag, decAttack, Encoding.ASCII.GetBytes(AAD));
            }
            Console.WriteLine("Атака 1 прошла (не должно быть!)");
        }
        catch (CryptographicException)
        {
            Console.WriteLine("Атака 1: ошибка проверки (tag mismatch) — успешно");
        }

        Console.WriteLine("\n-- Атака 2: изменяем AAD --");
        string aadAttack = "MSGTYPE=PAYMENT;ACC=" + LAST4 + ";V=2";
        try
        {
            using (var aes = new AesGcm(aesKey))
            {
                byte[] decAttack2 = new byte[cipher.Length];
                aes.Decrypt(nonce12, cipher, tag, decAttack2, Encoding.ASCII.GetBytes(aadAttack));
            }
            Console.WriteLine("Атака 2 прошла (не должно быть!)");
        }
        catch (CryptographicException)
        {
            Console.WriteLine("Атака 2: ошибка проверки (AAD изменён) — успешно");
        }
    }

    static string ToHex(byte[] data)
    {
        StringBuilder sb = new StringBuilder();
        foreach (byte b in data) sb.Append(b.ToString("X2"));
        return sb.ToString();
    }
}