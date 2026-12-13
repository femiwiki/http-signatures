<?php

declare(strict_types=1);

namespace Femiwiki\HttpSignatures\Tests;

use Femiwiki\HttpSignatures\Cavage;
use Femiwiki\HttpSignatures\Signature;
use GuzzleHttp\Psr7\HttpFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(Cavage::class)]
class SignRequestTest extends TestCase
{
    private const KEY_ID = 'https://fedi.example.org/actors/wiki#main-key';

    public function testSignRequestSignsAGet(): void
    {
        [$private, $public] = KeyPair::generate();
        $request = (new HttpFactory())->createRequest('GET', 'https://remote.example/users/a?page=1');
        $signed = Cavage::signRequest($request, self::KEY_ID, $private);

        $headers = [
            'host' => $signed->getHeaderLine('Host'),
            'date' => $signed->getHeaderLine('Date'),
        ];
        $this->assertSame('remote.example', $headers['host']);
        $parsed = Signature::parse($signed->getHeaderLine('Signature'));
        $this->assertNotNull($parsed);
        $this->assertSame(self::KEY_ID, $parsed->keyId);
        $this->assertSame(['(request-target)', 'host', 'date'], $parsed->headers);
        $this->assertNull($parsed->check('GET', $headers, '', time()));
        $this->assertTrue($parsed->verify('GET', '/users/a?page=1', $headers, $public));
    }

    public function testSignRequestKeepsThePortAndTheDigest(): void
    {
        [$private, $public] = KeyPair::generate();
        $request = (new HttpFactory())
            ->createRequest('POST', 'https://remote.example:8443/inbox')
            ->withHeader('Digest', 'SHA-256=abc');
        $signed = Cavage::signRequest($request, self::KEY_ID, $private, 1_792_320_000);
        $this->assertSame('remote.example:8443', $signed->getHeaderLine('Host'));
        $parsed = Signature::parse($signed->getHeaderLine('Signature'));
        $this->assertNotNull($parsed);
        $this->assertSame(['(request-target)', 'host', 'date', 'digest'], $parsed->headers);
        $headers = [
            'host' => $signed->getHeaderLine('Host'),
            'date' => $signed->getHeaderLine('Date'),
            'digest' => 'SHA-256=abc',
        ];
        $this->assertTrue($parsed->verify('POST', '/inbox', $headers, $public));
    }
}
