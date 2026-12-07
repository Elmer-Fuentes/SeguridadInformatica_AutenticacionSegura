// Autor: Elmer Fuentes | Carne: 25001787 | Version: 1.0.0
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;

record Usuario(string Nombre, byte[] Salt, byte[] Cifrado, byte[] Nonce, byte[] Tag,
               int Memoria, int Iteraciones, int Paralelismo);

sealed class Almacenamiento : IDisposable
{
    private readonly SqliteConnection db;
    public Almacenamiento(string ruta)
    {
        db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = ruta }.ToString());
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS Usuarios (
                Nombre TEXT PRIMARY KEY NOT NULL, Salt BLOB NOT NULL,
                HashCifrado BLOB NOT NULL, Nonce BLOB NOT NULL, Tag BLOB NOT NULL,
                Memoria INTEGER NOT NULL, Iteraciones INTEGER NOT NULL, Paralelismo INTEGER NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

//Generación del Salt aleatorio, cifrado del hash y almacenamiento mediante consultas parametrizadas.
    public bool Registrar(string nombre, string password, byte[] pepper)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(32);
        byte[] hash = Criptografia.Hash(password, salt, Criptografia.Memoria, Criptografia.Iteraciones, Criptografia.Paralelismo);
        try
        {
            var (cifrado, nonce, tag) = Criptografia.Cifrar(hash, pepper, nombre);
            using var cmd = db.CreateCommand();
            cmd.CommandText = """
                INSERT INTO Usuarios VALUES ($n,$s,$h,$v,$t,$m,$i,$p)
                ON CONFLICT(Nombre) DO NOTHING;
                """;
            cmd.Parameters.AddWithValue("$n", nombre); cmd.Parameters.AddWithValue("$s", salt);
            cmd.Parameters.AddWithValue("$h", cifrado); cmd.Parameters.AddWithValue("$v", nonce);
            cmd.Parameters.AddWithValue("$t", tag); cmd.Parameters.AddWithValue("$m", Criptografia.Memoria);
            cmd.Parameters.AddWithValue("$i", Criptografia.Iteraciones); cmd.Parameters.AddWithValue("$p", Criptografia.Paralelismo);
            return cmd.ExecuteNonQuery() == 1;
        }
        finally { CryptographicOperations.ZeroMemory(hash); }
    }

    public Usuario? Buscar(string nombre)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT * FROM Usuarios WHERE Nombre=$n";
        cmd.Parameters.AddWithValue("$n", nombre);
        using var r = cmd.ExecuteReader();
        return r.Read() ? new Usuario(r.GetString(0), (byte[])r[1], (byte[])r[2], (byte[])r[3], (byte[])r[4],
            r.GetInt32(5), r.GetInt32(6), r.GetInt32(7)) : null;
    }

    public void Mostrar()
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT * FROM Usuarios ORDER BY Nombre";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            Console.WriteLine($"Usuario: {r.GetString(0)}");
            foreach (int i in new[] {1,2,3,4})
                Console.WriteLine($"{r.GetName(i)}: {Convert.ToHexString((byte[])r[i])}");
            Console.WriteLine($"Memoria: {r.GetInt32(5)} KiB | Iteraciones: {r.GetInt32(6)} | Paralelismo: {r.GetInt32(7)}\n");
        }
        Console.WriteLine("No se almacena la contrasena ni el Pepper en SQLite.");
    }
    public void Dispose() => db.Dispose();
}
