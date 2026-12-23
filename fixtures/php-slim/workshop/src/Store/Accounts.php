<?php
/*
 * Orange fixture php-slim/workshop - accounts in the database
 * Author: Rhythm113
 */

namespace Workshop\Store;

final class Accounts
{
    public function __construct(private \PDO $db)
    {
    }

    public function check(string $email, string $password): ?array
    {
        $found = $this->db->prepare('SELECT id, role, hash FROM accounts WHERE email = ?');
        $found->execute([$email]);
        $row = $found->fetch(\PDO::FETCH_ASSOC);
        return $row && password_verify($password, $row['hash']) ? $row : null;
    }

    public function find(string $name): array
    {
        $found = $this->db->prepare('SELECT id, name, role FROM accounts WHERE name LIKE ?');
        $found->execute(['%' . $name . '%']);
        return $found->fetchAll(\PDO::FETCH_ASSOC);
    }

    public function wages(int $year): array
    {
        $found = $this->db->prepare('SELECT account, amount FROM wages WHERE year = ?');
        $found->execute([$year]);
        return $found->fetchAll(\PDO::FETCH_ASSOC);
    }

    public function setRole(int $person, string $role): void
    {
        $this->db->prepare('UPDATE accounts SET role = ? WHERE id = ?')->execute([$role, $person]);
    }
}
