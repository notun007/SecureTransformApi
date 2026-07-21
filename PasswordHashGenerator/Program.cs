using Microsoft.AspNetCore.Identity;

Console.Write("User ID: ");
var userId = Console.ReadLine()?.Trim();

if (string.IsNullOrWhiteSpace(userId))
{
    Console.Error.WriteLine("User ID is required.");
    return 1;
}

Console.Write("Password: ");
var password = ReadPassword();
Console.WriteLine();

if (string.IsNullOrWhiteSpace(password))
{
    Console.Error.WriteLine("Password is required.");
    return 1;
}

var hasher = new PasswordHasher<string>();
var hash = hasher.HashPassword(userId, password);

Console.WriteLine();
Console.WriteLine("Password hash:");
Console.WriteLine(hash);
return 0;

static string ReadPassword()
{
    var characters = new List<char>();

    while (true)
    {
        var key = Console.ReadKey(intercept: true);

        if (key.Key == ConsoleKey.Enter)
        {
            break;
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (characters.Count > 0)
            {
                characters.RemoveAt(characters.Count - 1);
            }

            continue;
        }

        if (!char.IsControl(key.KeyChar))
        {
            characters.Add(key.KeyChar);
        }
    }

    return new string(characters.ToArray());
}
