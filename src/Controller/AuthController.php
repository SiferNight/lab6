<?php
// src/Controller/AuthController.php

namespace App\Controller;

use App\Entity\Device;
use App\Entity\User;
use App\Repository\DeviceRepository;
use App\Repository\UserRepository;
use Doctrine\ORM\EntityManagerInterface;
use Lexik\Bundle\JWTAuthenticationBundle\Services\JWTTokenManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Annotation\Route;
use Symfony\Component\Security\Http\Attribute\CurrentUser;

class AuthController extends AbstractController
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private UserPasswordHasherInterface $passwordHasher,
        private JWTTokenManagerInterface $jwtManager,
        private DeviceRepository $deviceRepository,
        private UserRepository $userRepository
    ) {}

    #[Route('/api/login', name: 'api_login', methods: ['POST'])]
    public function login(Request $request): JsonResponse
    {
        $data = json_decode($request->getContent(), true);
        
        // Ищем пользователя по email
        $user = $this->userRepository->findOneBy(['email' => $data['email'] ?? '']);
        
        // Проверяем пароль
        if (!$user || !$this->passwordHasher->isPasswordValid($user, $data['password'] ?? '')) {
            return $this->json(['error' => 'Invalid credentials'], Response::HTTP_UNAUTHORIZED);
        }
        
        // Создаем access token (JWT)
        $accessToken = $this->jwtManager->create($user);
        
        // Генерируем refresh token
        $refreshToken = bin2hex(random_bytes(64));
        $refreshTokenHash = password_hash($refreshToken, PASSWORD_BCRYPT);
        
        // Ограничение: максимум 5 устройств
        $devices = $user->getDevices()->toArray();
        if (count($devices) >= 5) {
            // Сортируем по ID (старые первыми)
            usort($devices, function($a, $b) {
                return $a->getId() <=> $b->getId();
            });
            // Удаляем самые старые, оставляя 4 места для нового
            while (count($devices) >= 5) {
                $oldDevice = array_shift($devices);
                $this->entityManager->remove($oldDevice);
            }
        }
        
        // Создаем запись Device
        $device = new Device();
        $device->setUser($user);
        $device->setIp($request->getClientIp());
        $device->setUserAgent($request->headers->get('User-Agent'));
        $device->setRefreshToken($refreshTokenHash);
        $device->setIsRevoked(false);
        $device->setIsCompromised(false);
        $device->setExpiresAt((new \DateTimeImmutable())->modify('+7 days'));
        $device->setLastUsedAt(new \DateTimeImmutable());
        
        $this->entityManager->persist($device);
        $this->entityManager->flush();
        
        return $this->json([
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'device_id' => $device->getId()
        ]);
    }

    #[Route('/api/token/refresh', name: 'api_token_refresh', methods: ['POST'])]
    public function refresh(Request $request): JsonResponse
    {
        $data = json_decode($request->getContent(), true);
        $refreshToken = $data['refresh_token'] ?? null;
        
        if (!$refreshToken) {
            return $this->json(['error' => 'Refresh token is required'], Response::HTTP_BAD_REQUEST);
        }
        
        // Ищем устройство по refresh токену
        $device = $this->findDeviceByRefreshToken($refreshToken);
        
        if (!$device) {
            return $this->json(['error' => 'Invalid refresh token'], Response::HTTP_UNAUTHORIZED);
        }
        
        // Проверяем, не истек ли токен
        if ($device->getExpiresAt() < new \DateTimeImmutable()) {
            return $this->json(['error' => 'Token has expired'], Response::HTTP_UNAUTHORIZED);
        }
        
        // Проверяем, не отозван ли
        if ($device->isRevoked()) {
            // Если токен уже отозван, но его пытаются использовать - compromised!
            $device->setIsCompromised(true);
            $this->invalidateAllUserTokens($device->getUser());
            return $this->json(['error' => 'Token has been revoked'], Response::HTTP_UNAUTHORIZED);
        }
        
        // Проверяем, не скомпрометирован ли
        if ($device->isCompromised()) {
            $this->invalidateAllUserTokens($device->getUser());
            return $this->json(['error' => 'Token has been compromised'], Response::HTTP_UNAUTHORIZED);
        }
        
        $user = $device->getUser();
        
        // Генерируем новый refresh token
        $newRefreshToken = bin2hex(random_bytes(64));
        $newRefreshTokenHash = password_hash($newRefreshToken, PASSWORD_BCRYPT);
        
        // Обновляем device
        $device->setRefreshToken($newRefreshTokenHash);
        $device->setLastUsedAt(new \DateTimeImmutable());
        
        // Создаем новый access token
        $accessToken = $this->jwtManager->create($user);
        
        $this->entityManager->flush();
        
        return $this->json([
            'access_token' => $accessToken,
            'refresh_token' => $newRefreshToken
        ]);
    }

    #[Route('/api/logout', name: 'api_logout', methods: ['POST'])]
    public function logout(Request $request, #[CurrentUser] ?User $user): JsonResponse
    {
        if (!$user) {
            return $this->json(['error' => 'Not authenticated'], Response::HTTP_UNAUTHORIZED);
        }
        
        $data = json_decode($request->getContent(), true);
        $refreshToken = $data['refresh_token'] ?? null;
        
        if ($refreshToken) {
            $device = $this->findDeviceByRefreshToken($refreshToken);
            
            if ($device && $device->getUser() === $user) {
                $device->setIsRevoked(true);
                $this->entityManager->flush();
                return $this->json(['message' => 'Logged out successfully']);
            }
        }
        
        return $this->json(['error' => 'Invalid token'], Response::HTTP_BAD_REQUEST);
    }

    #[Route('/api/devices', name: 'api_devices', methods: ['GET'])]
    public function devices(#[CurrentUser] ?User $user): JsonResponse
    {
        if (!$user) {
            return $this->json(['error' => 'Not authenticated'], Response::HTTP_UNAUTHORIZED);
        }
        
        // Явно получаем пользователя из репозитория, чтобы подгрузить коллекцию devices
        $userWithDevices = $this->userRepository->find($user->getId());
        $devices = $userWithDevices->getDevices();
        
        $deviceList = [];
        foreach ($devices as $device) {
            $deviceList[] = [
                'id' => $device->getId(),
                'ip' => $device->getIp(),
                'user_agent' => $device->getUserAgent(),
                'last_used_at' => $device->getLastUsedAt()?->format('Y-m-d H:i:s'),
                'expires_at' => $device->getExpiresAt()->format('Y-m-d H:i:s'),
                'is_revoked' => $device->isRevoked(),
                'is_compromised' => $device->isCompromised()
            ];
        }
        
        return $this->json(['devices' => $deviceList]);
    }
    
    /**
     * Поиск устройства по refresh токену
     */
    private function findDeviceByRefreshToken(string $refreshToken): ?Device
    {
        // Получаем все устройства (неэффективно, но из-за хэша так нужно)
        $devices = $this->deviceRepository->findAll();
        
        foreach ($devices as $device) {
            if (password_verify($refreshToken, $device->getRefreshToken())) {
                return $device;
            }
        }
        
        return null;
    }
    
    /**
     * Инвалидация всех токенов пользователя
     */
    private function invalidateAllUserTokens(User $user): void
    {
        // Загружаем пользователя с устройствами
        $userWithDevices = $this->userRepository->find($user->getId());
        
        foreach ($userWithDevices->getDevices() as $device) {
            if (!$device->isRevoked()) {
                $device->setIsRevoked(true);
                $device->setIsCompromised(true);
            }
        }
        $this->entityManager->flush();
    }
}