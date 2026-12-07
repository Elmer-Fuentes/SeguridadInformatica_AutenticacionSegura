// Autor: Elmer Fuentes | Carne: 25001787 | Version: 1.0.0
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

static class Criptografia
{
    public const int Memoria = 65536, Iteraciones = 3, Paralelismo = 1;

    public static byte[] Hash(string password, byte[] salt, int memoria, int iteraciones, int paralelo)
    {
        if (memoria != Memoria || iteraciones != Iteraciones || paralelo != Paralelismo)
            throw new CryptographicException("Parametros no admitidos en esta version.");
        byte[] entrada = Encoding.UTF8.GetBytes(password);
        try
        {
            using var argon = new Argon2id(entrada)
            {
                Salt = salt, MemorySize = memoria,
                Iterations = iteraciones, DegreeOfParallelism = paralelo
            };
            return argon.GetBytes(32);
        }
        finally { CryptographicOperations.ZeroMemory(entrada); }
    }

    public static (byte[] Cifrado, byte[] Nonce, byte[] Tag) Cifrar(byte[] hash, byte[] pepper, string usuario)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(12), tag = new byte[16], cifrado = new byte[hash.Length];
        using var aes = new AesGcm(pepper, 16);
        aes.Encrypt(nonce, hash, cifrado, tag, Encoding.UTF8.GetBytes(usuario));
        return (cifrado, nonce, tag);
    }

    public static bool Verificar(string password, Usuario u, byte[] pepper)
    {
        byte[] calculado = Hash(password, u.Salt, u.Memoria, u.Iteraciones, u.Paralelismo);
        byte[] original = new byte[32];
        try
        {
            using var aes = new AesGcm(pepper, 16);
            aes.Decrypt(u.Nonce, u.Cifrado, u.Tag, original, Encoding.UTF8.GetBytes(u.Nombre));
            return CryptographicOperations.FixedTimeEquals(calculado, original);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(calculado);
            CryptographicOperations.ZeroMemory(original);
        }
    }
}
