# http-signatures

Sign and verify HTTP signatures as ActivityPub servers use them, in PHP.

So far it covers [draft-cavage-http-signatures-12] the way Mastodon uses it:
`rsa-sha256` over `(request-target)`, `host`, `date` and, on a POST, `digest`.
[RFC 9421] will come as its own class beside it.

`Cavage`, `Signature` and `Digest` do no I/O and need nothing but the `openssl`
extension.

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

## Fetching the sender's key

`Verifier` fetches the sender's public key with any [PSR-18] HTTP client and
keeps it in any [PSR-16] cache. It takes a key only when its owner is
confirmed: the key came from the owner's own actor document, or else the owner,
on the same host as the key, lists the same key. A key that fails to verify a
signature is fetched again at most once per five minutes.

```php
use Femiwiki\HttpSignatures\Cavage;
use Femiwiki\HttpSignatures\DocumentFetcher;
use Femiwiki\HttpSignatures\RemoteKeys;
use Femiwiki\HttpSignatures\Verifier;
use Psr\Http\Message\RequestInterface;

// $client: a PSR-18 client that does not follow redirects, with a short timeout
// $requestFactory: a PSR-17 request factory
$fetcher = new DocumentFetcher(
    $client,
    $requestFactory,
    // Optional: sign the GETs as an actor of your own, for servers that refuse
    // unsigned fetches (Mastodon's secure mode)
    fn (RequestInterface $request): RequestInterface => Cavage::signRequest($request, $instanceKeyId, $instancePrivateKeyPem),
);
$keys = new RemoteKeys($fetcher, $cache);
$actorId = (new Verifier($keys))->verify('POST', $target, $headers, $body);
// null when the signature is not good

// When an actor is deleted
$keys->forget($keyId);
```

`DocumentFetcher::getFetched()` gives back the actor document a key came from,
so you need not fetch it again.

It was split out of [FediFeeds](https://github.com/femiwiki/FediFeeds), which
keeps its MediaWiki adapters.

Licensed under the [Apache License 2.0](LICENSE).

[draft-cavage-http-signatures-12]: https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12
[RFC 9421]: https://www.rfc-editor.org/rfc/rfc9421
[PSR-16]: https://www.php-fig.org/psr/psr-16/
[PSR-18]: https://www.php-fig.org/psr/psr-18/
