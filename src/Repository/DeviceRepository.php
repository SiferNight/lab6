<?php

namespace App\Repository;

use App\Entity\Device;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

class DeviceRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, Device::class);
    }

    public function findOneByRefreshToken(string $rawRefreshToken): ?Device
    {
        $devices = $this->findAll();

        foreach ($devices as $device) {
            if (password_verify($rawRefreshToken, $device->getRefreshToken())) {
                return $device;
            }
        }

        return null;
    }
}