# Omniauth Citadele

Omniauth strategy for using Citadele as an authentication service provider.

Supported Ruby versions: 2.7+

## Related projects

- [omniauth-dnb](https://github.com/mitigate-dev/omniauth-dnb) - strategy for authenticating with DNB
- [omniauth-nordea](https://github.com/mitigate-dev/omniauth-nordea) - strategy for authenticating with Nordea
- [omniauth-seb-elink](https://github.com/mitigate-dev/omniauth-seb-elink) - strategy for authenticating with SEB
- [omniauth-swedbank](https://github.com/mitigate-dev/omniauth-swedbank) - strategy for authenticating with Swedbank

## Installation

Add these lines to your application's Gemfile (omniauth-rails_csrf_protection is required if using Rails):

    gem 'omniauth-rails_csrf_protection'
    gem 'omniauth-citadele'

And then execute:

    $ bundle

Or install it yourself as:

    $ gem install omniauth-rails_csrf_protection omniauth-citadele

## Usage

Here's a quick example, adding the middleware to a Rails app
in `config/initializers/omniauth.rb`:

```ruby
Rails.application.config.middleware.use OmniAuth::Builder do
  provider :citadele,
    File.read('path/to/private.key'),
    File.read('path/to/private.crt'),
    File.read('path/to/bank.crt'),
    ENV['CITADELE_FROM'], site: ENV['CITADELE_SITE']
end
```

## Response validation

A response from the bank is accepted only when it belongs to the login that was
started in the same session:

- The request phase keeps the `RequestUID` it sends to the bank in the session
  (key `omniauth.citadele.request_uid`). The callback phase requires the
  response to carry the same `RequestUID`. The stored value is good for one
  callback, so each login accepts one response.
- The `Timestamp` of the response, which is read as local time in Riga, has to
  be within `max_response_age` seconds of the current time. The default is 300:

  ```ruby
  provider :citadele, private_key, private_crt, bank_crt, from, max_response_age: 300
  ```

  Keep the clock of the server synchronized.

- The fields of the response are read from the content that the signature of
  the bank covers, each from its place in the document, and none of them may
  occur more than once.
- The `Code` of the response has to be `100`.

A response that does not pass ends in one of the failures
`invalid_response_request_uid_err`, `invalid_response_timestamp_err`,
`invalid_response_format_err` and `unsupported_response_code`.

### Session cookie

The bank sends the user back with a cross-site `POST`. The browser has to
include the session cookie in that request, which it does only for a cookie
set with `SameSite=None; Secure`. With `SameSite=Lax` (the default in Rails)
or `SameSite=Strict` the callback does not see the session of the
login and every login fails with `invalid_response_request_uid_err`.

In a Rails app with the cookie session store:

```ruby
Rails.application.config.session_store :cookie_store,
  key: '_my_app_session', same_site: :none, secure: true
```

## Auth Hash

Here's an example Auth Hash available in `request.env['omniauth.auth']`:

```ruby
{
  provider: 'citadele',
  uid: '000000-00000',
  info: {
    full_name: 'TestDP AŠĶŪO'
  },
  extra: {
    raw_info: {
      xmldata: '<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<FIDAVISTA xmlns=\"http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:schemaLocation=\"http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2 http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2/fidavista.xsd\"><Header><Timestamp>20170502142652000</Timestamp><From>10000</From><Extension><Amai xmlns=\"http://online.citadele.lv/XMLSchemas/amai/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:schemaLocation=\"http://online.citadele.lv/XMLSchemas/amai/ http://online.citadele.lv/XMLSchemas/amai/amai.xsd\"><Request>AUTHRESP</Request><RequestUID>258e4526-8129-468f-832a-493807346f96</RequestUID><Version>5.0</Version><Language>LV</Language><PersonCode>00000000000</PersonCode><Person>TestDP AŠĶŪO</Person><Code>100</Code><SignatureData><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/><SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><Reference URI=\"\"><Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></Transforms><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><DigestValue>E3FoLc7qCoWppsPn5BPdY5GJg6CGj3BEOfoaKLsrbqI=</DigestValue></Reference></SignedInfo><SignatureValue>...</SignatureValue><KeyInfo><X509Data><X509SubjectName>...</X509SubjectName><X509Certificate>...</X509Certificate></X509Data></KeyInfo></Signature></SignatureData></Amai></Extension></Header></FIDAVISTA>'
    }
  }
}
```

## Contributing

1. Fork it
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create new Pull Request
