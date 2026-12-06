# Interceptors: a word of caution about PQC results

[Home](Home.md) › Interceptors

Before you trust any post-quantum cryptography (PQC) result, ask one question: **who is
my browser actually talking to?** On many company laptops and networks the honest answer
is: *not the website*.

![The interceptor in the middle: your browser makes leg 1 with the interceptor, which the cop judges for PQC key exchange; the interceptor holds the keys, decrypts all traffic and makes its own leg 2 to the site, which nobody sees](images/interceptor.svg)

## What an interceptor is

Antivirus products, endpoint security agents, secure web gateways, cloud proxies,
company TLS-inspection proxies and debugging proxies (mitmproxy, Fiddler, Charles, Burp
Suite) inspect HTTPS by **terminating** it. They install their own root certificate on
the device, present a certificate of their own for every site, decrypt the traffic,
look at it, and open a **second connection** to the real site.

So every HTTPS connection becomes two:

- **Leg 1**, browser to interceptor. This is the handshake your browser makes, and the
  only one Schrödinger’s Cop can see.
- **Leg 2**, interceptor to site. Made by the product, with its own TLS library and its
  own choice of key exchange. **Nobody in the browser sees it.**

## Why this is a real concern for PQC

1. **A green leg 1 can hide a classical leg 2.** If the interceptor talks PQC to your
   browser but classical to the site, the traffic that crosses the internet is still open
   to harvest-now-decrypt-later. The part that matters most is the part you cannot see.
2. **A red leg 1 can blame the wrong party.** Many products do not offer PQC hybrid
   groups yet. Then *every* endpoint looks red, and the site gets blamed for your network.
3. **The interceptor holds the keys.** It sees every password, every token, every
   payment in clear text. It is a high-value target, and its own cryptography and
   patching decide how safe all your traffic is.
4. **Your evidence becomes evidence about the product.** A recording made behind an
   interceptor describes the interceptor, not the site. Sending such a recording to a
   vendor as proof is unfair to them.
5. **It can sit in your pipeline too.** A CI runner behind a TLS-inspecting egress
   proxy would report every endpoint as red and fail every build for the wrong reason.

## What the cop does about it

The extension recognises the certificate issuers of about 35 interception products, and
one private issuer that signs certificates for three or more unrelated sites, which is
what a proxy looks like.

**Behind anything not on your trusted list**, endpoints are **Intercepted**, shown in
yellow, counted as neither red nor green, and the outcome becomes **Needs
investigation**. Here is the same release of the demo shop recorded behind mitmproxy:

![Needs investigation: nothing is red, but mitmproxy, which is not on the trusted list, terminated TLS. 9 of 9 endpoints intercepted](images/result-intercepted.png)

Open one endpoint and it says exactly why. Note the key exchange group: leg 1 even used
PQC key exchange (`X25519MLKEM768`), but that says nothing about the site, so the cop
refuses to call it green:

![An intercepted endpoint opened: certificate issued by mitmproxy, not on your trusted list, so the evidence describes that product and not this endpoint. Leg 1 negotiated the PQC hybrid X25519MLKEM768](images/endpoint-intercepted.png)

**Behind a product you trust** (by default: antivirus, endpoint security and security
gateways), the endpoint is judged by leg 1, like any other connection, but the row says
**Via <product> (trusted)** and the interception flag stays. Trust is *your decision
about the product*. It is not evidence about the site.

Debugging proxies, caching proxies and content filters are **not** trusted by default.
The list is under **Settings › Advanced › Trusted TLS interception**, with a box for your
organisation’s own proxy CA:

![Settings, Advanced, Trusted TLS interception: antivirus and security gateways ticked, debugging and testing proxies such as mitmproxy, Fiddler, Charles and Burp Suite not ticked](images/settings-trusted-interception.png)

**In the pipeline**, the gate runner checks first that it can negotiate PQC key exchange
at all. If it cannot, it stops with **exit code 3** and does not run the journey,
because its verdicts would describe the runner, not the site.

## What to do

| Situation | Do this |
| --- | --- |
| “Needs investigation” on your laptop | Find out what terminates TLS. Ask IT. Do not trust it just to make the yellow go away |
| You need evidence about the site | Record from a clean profile on a network without inspection (home, mobile hotspot, a cloud VM) |
| You must work behind the company proxy | Trust it under **Other trusted certificate issuers**, and remember that green means leg 1 only |
| You want to know if it is the site or the network | Record the same journey on both networks and **Compare** them ([how](Snapshots-and-Compare.md)) |
| Gate exits with code 3 in CI | Run the gate on a runner without TLS inspection, or exempt the journey’s hosts from inspection |
| You own the interceptor | Ask its vendor: does it support hybrid key exchange on *both* legs? It is part of your PQC migration too |
| You recorded through Burp or mitmproxy for testing | Fine for debugging, but never use that recording as a baseline or as evidence |

> **Keep the trusted list short and specific.** It is matched by issuer name, so a
> vague line can trust more than you meant. Every change applies to a recording when it
> is next opened; the History list keeps the outcome a recording had when it stopped.

## The honest summary

Interceptors are often there for good reasons: malware protection, data-loss prevention,
your company’s own security policy. But they are also **a third party in the middle
of every connection, holding the keys**, and they are a part of your PQC migration
that is easy to forget. The cop will always tell you when it sees one. What you
trust is up to you.

More detail: [TLS interception](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/features.md#tls-interception)
in the user guide and the interception section of
[known limits](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/known-limits.md).
