<?php
/*
 * Orange fixture php-slim/workshop - orders in the database
 * Author: Rhythm113
 */

namespace Workshop\Store;

final class Orders
{
    public function __construct(private \PDO $db)
    {
    }

    public function of(int $account, string $state, int $page): array
    {
        $found = $this->db->prepare('SELECT * FROM orders WHERE account = ? AND state = ? LIMIT 20 OFFSET ?');
        $found->execute([$account, $state, ($page - 1) * 20]);
        return $found->fetchAll(\PDO::FETCH_ASSOC);
    }

    public function add(int $account, string $device, string $fault): int
    {
        $this->db->prepare('INSERT INTO orders (account, device, fault, state) VALUES (?, ?, ?, ?)')
            ->execute([$account, $device, $fault, 'open']);
        return (int) $this->db->lastInsertId();
    }

    public function one(int $id): ?array
    {
        $found = $this->db->prepare('SELECT * FROM orders WHERE id = ?');
        $found->execute([$id]);
        return $found->fetch(\PDO::FETCH_ASSOC) ?: null;
    }

    public function cancel(int $id, int $account): void
    {
        $this->db->prepare('UPDATE orders SET state = ? WHERE id = ? AND account = ?')->execute(['cancelled', $id, $account]);
    }

    public function remove(int $id): void
    {
        $this->db->prepare('DELETE FROM orders WHERE id = ?')->execute([$id]);
    }
}
