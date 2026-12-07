// Universidad Galileo | Seguridad Informatica - Unidad 6 | Actividad 8
// Autor: Elmer Fuentes | Carne: 25001787 | Version: 1.0.0
using System.Security.Cryptography;
using System.Text;

string datos = Path.Combine(Directory.GetCurrentDirectory(), "Datos");
string rutaDb = Path.Combine(datos, "usuarios.db");
string carpetaClave = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Galileo_U6_25001787");
string rutaClave = Path.Combine(carpetaClave, "pepper.key");
byte[]? pepper = null;
try
{
    Directory.CreateDirectory(datos);
    Directory.CreateDirectory(carpetaClave);
    if (!File.Exists(rutaClave))
    {
        if (File.Exists(rutaDb)) throw new InvalidOperationException("Falta el Pepper original. No se generara otro.");
        byte[] nueva = RandomNumberGenerator.GetBytes(32);
        try { using var f = new FileStream(rutaClave, FileMode.CreateNew); f.Write(nueva); }
        finally { CryptographicOperations.ZeroMemory(nueva); }
    }
    pepper = File.ReadAllBytes(rutaClave);
    if (pepper.Length != 32) throw new CryptographicException("Pepper invalido.");
    using var db = new Almacenamiento(rutaDb);
    Console.WriteLine("UNIVERSIDAD GALILEO | ACTIVIDAD 8 | Autor: Elmer Fuentes | 25001787");
    Console.WriteLine("Argon2id + Salt + factor de trabajo + AES-256-GCM + Pepper");
    Console.WriteLine("Pepper externo cargado (valor oculto). SQLite inicializado.");
    while (true)
    {
        Console.WriteLine("\n1. Registrar usuario  2. Autenticar  3. Ver almacenamiento  4. Salir");
        Console.Write("Opcion: "); string? opcion = Console.ReadLine();
        if (opcion is null or "4") break;
        if (opcion == "3") { db.Mostrar(); continue; }
        if (opcion is not ("1" or "2")) continue;
        Console.Write("Usuario: "); string nombre = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        if (nombre.Length is < 1 or > 64) { Console.WriteLine("Usuario invalido."); continue; }
        string password = LeerClave("Contrasena: ");
        if (opcion == "1")
        {
            if (password.Length < 15 || password.Length > 128) { Console.WriteLine("Utilice entre 15 y 128 caracteres."); continue; }
            if (password != LeerClave("Repetir contrasena: ")) { Console.WriteLine("Las contrasenas no coinciden."); continue; }
            Console.WriteLine(db.Registrar(nombre, password, pepper) ? "REGISTRO EXITOSO: Salt generado, hash Argon2id cifrado y almacenado." : "Usuario ya registrado.");
        }
        else
        {
            Usuario? u = db.Buscar(nombre);
            bool valido = false;
            try
            {
                if (u != null) valido = Criptografia.Verificar(password, u, pepper);
                else CryptographicOperations.ZeroMemory(Criptografia.Hash(password, new byte[32], Criptografia.Memoria, Criptografia.Iteraciones, Criptografia.Paralelismo));
            }
            catch (CryptographicException) { valido = false; }
            Console.WriteLine(valido ? "ACCESO AUTORIZADO: hashes coinciden." : "ACCESO DENEGADO: credenciales invalidas.");
            if (!valido) Thread.Sleep(1000);
        }
    }
}
catch (Exception ex) { Console.Error.WriteLine($"Error de laboratorio: {ex.GetType().Name}. {ex.Message}"); Environment.ExitCode = 1; }
finally { if (pepper != null) CryptographicOperations.ZeroMemory(pepper); }

static string LeerClave(string mensaje)
{
    Console.Write(mensaje);
    var texto = new StringBuilder();
    while (true)
    {
        var tecla = Console.ReadKey(true);
        if (tecla.Key == ConsoleKey.Enter) break;
        if (tecla.Key == ConsoleKey.Backspace && texto.Length > 0) { texto.Length--; Console.Write("\b \b"); }
        else if (!char.IsControl(tecla.KeyChar) && texto.Length < 128) { texto.Append(tecla.KeyChar); Console.Write('*'); }
    }
    Console.WriteLine(); return texto.ToString();
}
