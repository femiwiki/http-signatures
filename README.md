# http-signatures

Sign and verify HTTP signatures as ActivityPub servers use them, in PHP.

So far it covers [draft-cavage-http-signatures-12] the way Mastodon uses it:
`rsa-sha256` over `(request-target)`, `host`, `date` and, on a POST, `digest`.
[RFC 9421] will come as its own class beside it.

The library does no I/O and needs nothing but the `openssl` extension and,
for `Cavage::signRequest()`, the PSR-7 interfaces.

```php
use Femiwiki\HttpSignatures\Cavage;
use Femiwiki\HttpSignatures\Digest;
use Femiwiki\HttpSignatures\Signature;

// Sending
$headers = [
    'host' => 'remote.example',
    'date' => gmdate('D, d M Y H:i:s \G\M\T'),
    'digest' => Digest::of($body),
];
$headers['signature'] = Cavage::sign('POST', '/inbox', $headers, $keyId, $privateKeyPem);

// Receiving, with headers keyed by lower-case name
$signature = Signature::parse($headers['signature']);
if ($signature && $signature->check('POST', $headers, $body, time()) === null) {
    $good = $signature->verify('POST', $target, $headers, $publicKeyPemOf($signature->keyId));
}
```

To sign a PSR-7 request, such as a GET of a remote actor as your own actor,
use `Cavage::signRequest($request, $keyId, $privateKeyPem)`. It signs over
`(request-target)`, `host`, `date` and, if the request has one, `digest`.

Fetching the sender's key and checking who owns it are not part of HTTP
Signatures and are left to the caller.

It was split out of [FediFeeds](https://github.com/femiwiki/FediFeeds), which
keeps its MediaWiki adapters.

Licensed under the [Apache License 2.0](LICENSE).

[draft-cavage-http-signatures-12]: https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12
[RFC 9421]: https://www.rfc-editor.org/rfc/rfc9421
