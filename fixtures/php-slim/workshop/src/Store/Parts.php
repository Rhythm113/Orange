<?php
/*
 * Orange fixture php-slim/workshop - parts in the database
 * Author: Rhythm113
 */

namespace Workshop\Store;

final class Parts
{
    public function __construct(private \PDO $db)
    {
    }

    public function by(string $maker): array
    {
        $found = $this->db->prepare('SELECT * FROM parts WHERE maker = ?');
        $found->execute([$maker]);
        return $found->fetchAll(\PDO::FETCH_ASSOC);
    }

    public function like(string $text): array
    {
        return $this->db->query("SELECT sku, name FROM parts WHERE name LIKE '%" . $text . "%'")->fetchAll(\PDO::FETCH_ASSOC);
    }

    public function makers(string $sort): array
    {
        return $this->db->query('SELECT DISTINCT maker FROM parts ORDER BY ' . $sort)->fetchAll(\PDO::FETCH_ASSOC);
    }

    public function save(string $sku, int $stock, string $price): void
    {
        $this->db->prepare('UPDATE parts SET stock = ?, price = ? WHERE sku = ?')->execute([$stock, $price, $sku]);
    }
}
