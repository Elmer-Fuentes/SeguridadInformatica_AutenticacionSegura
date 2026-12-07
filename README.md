# Actividad 8 — Almacenamiento y autenticación de contraseñas
Universidad Galileo | Seguridad Informática | Unidad 6
Autor: Elmer Fuentes | Carné: 25001787 | Versión 1.0.0

## Ejecución (Windows)
Extraer el ZIP, abrir PowerShell en la carpeta del proyecto y ejecutar `dotnet restore`, `dotnet build`, `dotnet run`. Requiere SDK .NET 10 y acceso a NuGet. Usar una terminal interactiva. Abrir la carpeta con `code .` para capturar código.

## Pruebas y evidencias en orden
Mantener visible la barra de tareas de Windows con fecha y hora. No usar contraseñas reales.
1. Compilación exitosa.
2. Criptografia.cs: Argon2id, Salt recibido, memoria 64 MiB, 3 iteraciones, paralelismo 1; AES-GCM y comparación en tiempo constante.
3. Program.cs: creación/carga del Pepper externo (sin mostrar su contenido) y Almacenamiento.cs: generación del Salt, INSERT parametrizado y esquema SQLite.
4. Registrar usuario `alumno` con una contraseña ficticia de 15 caracteres o más, repetirla y mostrar el éxito.
5. Opción 3: mostrar el Salt, hash cifrado, nonce, tag y parámetros. Registrar un segundo usuario con la misma contraseña ficticia y comprobar que los Salt son distintos (opcional).
6. Opción 2: autenticar con contraseña correcta; repetir con una incorrecta y capturar ambos resultados.
7. Salir y ejecutar de nuevo: verificar persistencia y autenticación (opcional).

## Justificación
Argon2id aumenta el costo de ataques offline mediante memoria e iteraciones. El Salt aleatorio evita reutilizar resultados precalculados entre usuarios. AES-256-GCM protege el hash con una clave externa (Pepper), nonce aleatorio y etiqueta de autenticación; el nombre de usuario se autentica como dato asociado. La comparación de tiempo constante reduce filtraciones por comparación. SQLite usa parámetros SQL y no almacena contraseñas en claro. El Pepper está separado en el perfil local de Windows (%LOCALAPPDATA%/Galileo_U6_25001787/pepper.key); no se incluye en el repositorio. Esta separación es demostrativa, no equivale a un almacén de secretos de producción: si se compromete la cuenta local, podrían obtenerse ambos archivos. No perder ni compartir la clave. Para producción: gestor de secretos, limitación robusta de intentos, TLS y MFA. La pausa de un segundo es solo demostrativa.

## ¿Sustituye 2FA?
No. Protege credenciales almacenadas, pero la contraseña sigue siendo un único factor (conocimiento). Si se obtiene por phishing, un atacante puede utilizarla. Un segundo factor independiente, preferiblemente resistente al phishing, reduce ese riesgo.

## Referencias
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- RFC 9106 (Argon2): https://www.rfc-editor.org/rfc/rfc9106
- Microsoft AesGcm: https://learn.microsoft.com/dotnet/api/system.security.cryptography.aesgcm
- Microsoft FixedTimeEquals: https://learn.microsoft.com/dotnet/api/system.security.cryptography.cryptographicoperations.fixedtimeequals
- OWASP MFA Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html

## Entrega
PDF 25001787.pdf con portada (Elmer Leonel De La Cruz Fuentes, Ing. Randy Fernando Juárez Najarro), evidencias reales, descripciones, justificación, respuesta 2FA y referencias. No se incluyen capturas simuladas. Compilación y ejecución pendientes de comprobar en Windows.
