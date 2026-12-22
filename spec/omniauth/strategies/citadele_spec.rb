require 'spec_helper'
require 'rack-protection'
require 'rack/session'

describe OmniAuth::Strategies::Citadele do
  PRIVATE_KEY = File.read(File.join(RSpec.configuration.cert_folder, 'request.key'))
  PRIVATE_CRT = File.read(File.join(RSpec.configuration.cert_folder, 'request.crt'))
  PUBLIC_CRT = File.read(File.join(RSpec.configuration.cert_folder, 'response.crt'))
  RESPONSE_KEY = File.read(File.join(RSpec.configuration.cert_folder, 'response.key'))

  let(:app){ Rack::Builder.new do |b|
    b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
    b.use(OmniAuth::Strategies::Citadele, PRIVATE_KEY, PRIVATE_CRT, PUBLIC_CRT, 'MY_FROM')
    b.run lambda{|env| [404, {}, ['Not Found']]}
  end.to_app }

  let(:token){ Rack::Protection::AuthenticityToken.random_token }

  let(:last_response_xmldata) { last_response.body.match(/name="xmldata" type="hidden" value="([^"]*)"/)[1] }

  context 'request phase' do
    let!(:timestamp) { '20170905175959000' }
    let!(:request_uid) { '7387bf5b-fa27-4fdd-add6-a6bfb2599f77' }

    it 'displays a single form' do
      post_to_request_phase_path
      expect(last_response.status).to eq(200)
      expect(last_response.body.scan('<form').size).to eq(1)
    end

    it 'has JavaScript code to submit the form after it is created' do
      post_to_request_phase_path
      expect(last_response.body).to be_include('</form><script type="text/javascript">document.forms[0].submit();</script>')
    end

    it 'has hidden input field xmldata with required data' do
      allow_any_instance_of(OmniAuth::Strategies::Citadele).to receive(:timestamp).and_return(timestamp)
      allow_any_instance_of(OmniAuth::Strategies::Citadele).to receive(:request_uid).and_return(request_uid)
      post_to_request_phase_path

      priv_key = OpenSSL::PKey::RSA.new(PRIVATE_KEY)
      priv_crt = OpenSSL::X509::Certificate.new(PRIVATE_CRT)
      x509_subject_name = priv_crt.subject.to_s
      x509_certificate = priv_crt.to_s.gsub(/[-]{5}(BEGIN|END).*?[-]{5}/, '').gsub('\n', '')
      doc = Nokogiri::XML(last_response_xmldata.gsub!('&quot;','"'))
      doc.remove_namespaces!
      sent_values = {
        timestamp: doc.xpath("//Timestamp").text, # Verify
        from: doc.xpath("//From").text,
        request: doc.xpath("//Request").text,
        request_uid: doc.xpath("//RequestUID").text, # Verify
        version: doc.xpath("//Version").text,
        language: doc.xpath("//Language").text,
        return_url: doc.xpath("//ReturnURL").text,
        x509_subject_name: doc.xpath("//X509SubjectName").text,
        x509_certificate: doc.xpath("//X509Certificate").text
      }

      expect(sent_values[:timestamp]).to eq timestamp
      expect(sent_values[:from]).to eq 'MY_FROM'
      expect(sent_values[:request]).to eq 'AUTHREQ'
      expect(sent_values[:request_uid]).to eq request_uid
      expect(sent_values[:version]).to eq '5.0'
      expect(sent_values[:language]).to eq 'EN'
      expect(sent_values[:return_url]).to eq 'http://example.org/auth/citadele/callback'
      expect(sent_values[:x509_subject_name]).to eq x509_subject_name
      expect(sent_values[:x509_certificate]).to eq x509_certificate
    end

    it 'xmldata has a correct signature' do
      allow_any_instance_of(OmniAuth::Strategies::Citadele).to receive(:timestamp).and_return(timestamp)
      allow_any_instance_of(OmniAuth::Strategies::Citadele).to receive(:request_uid).and_return(request_uid)
      post_to_request_phase_path

      signed_xml = <<~XML
        #{last_response_xmldata.gsub('&quot;','"')}
      XML
      pub_crt = OpenSSL::X509::Certificate.new(PRIVATE_CRT).public_key
      xmldsig = Xmldsig::SignedDocument.new(signed_xml)
      expect(xmldsig.validate(pub_crt)).to be_truthy
    end

    it 'keeps the RequestUID of the request in the session' do
      post_to_request_phase_path
      doc = Nokogiri::XML(last_response_xmldata.gsub('&quot;','"'))
      doc.remove_namespaces!
      sent_request_uid = doc.xpath("//RequestUID").text

      expect(sent_request_uid).to match(/\A\h{8}-\h{4}-\h{4}-\h{4}-\h{12}\z/)
      expect(last_request.env['rack.session']['omniauth.citadele.request_uid']).to eq(sent_request_uid)
    end

    context 'with default options' do
      it 'has the default action tag value' do
        post_to_request_phase_path
        expect(last_response.body).to be_include("action='https://online.citadele.lv/amai/start.htm'")
      end
    end

    context 'with custom options' do
      let(:app){ Rack::Builder.new do |b|
        b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
        b.use(OmniAuth::Strategies::Citadele, PRIVATE_KEY, PRIVATE_CRT, PUBLIC_CRT, 'MY_FROM',
          site: 'https://test.lv/banklink')
        b.run lambda{|env| [404, {}, ['Not Found']]}
      end.to_app }

      it 'has the custom action tag value' do
        post_to_request_phase_path
        expect(last_response.body).to be_include("action='https://test.lv/banklink'")
      end
    end

    context 'with non-existant private key file' do
      let(:app){ Rack::Builder.new do |b|
        b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
        b.use(OmniAuth::Strategies::Citadele, 'missing-private-key-file.pem', PRIVATE_CRT, PUBLIC_CRT, 'MY_FROM')
        b.run lambda{|env| [404, {}, ['Not Found']]}
      end.to_app }

      it 'redirects to /auth/failure with appropriate query params' do
        post_to_request_phase_path
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq('/auth/failure?message=private_key_load_err&strategy=citadele')
      end
    end

    context 'with non-existant private certificate file' do
      let(:app){ Rack::Builder.new do |b|
        b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
        b.use(OmniAuth::Strategies::Citadele, PRIVATE_KEY, 'missing-private-crt-file.pem', PUBLIC_CRT, 'MY_FROM')
        b.run lambda{|env| [404, {}, ['Not Found']]}
      end.to_app }

      it 'redirects to /auth/failure with appropriate query params' do
        post_to_request_phase_path
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq('/auth/failure?message=private_crt_load_err&strategy=citadele')
      end
    end

    def post_to_request_phase_path
      post(
        '/auth/citadele',
        {},
        'rack.session' => {csrf: token},
        'HTTP_X_CSRF_TOKEN' => token
      )
    end
  end

  context 'callback phase' do
    let(:auth_hash){ last_request.env['omniauth.auth'] }
    let(:response_xmldata) do
      <<~XML
      <?xml version="1.0" encoding="UTF-8"?><FIDAVISTA xmlns="http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2 http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2/fidavista.xsd"><Header><Timestamp>20170502115836000</Timestamp><From>10000</From><Extension><Amai xmlns="http://online.citadele.lv/XMLSchemas/amai/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://online.citadele.lv/XMLSchemas/amai/ http://online.citadele.lv/XMLSchemas/amai/amai.xsd"><Request>AUTHRESP</Request><RequestUID>9209d453-6486-407f-9a5a-522b00e59ced</RequestUID><Version>5.0</Version><Language>LV</Language><PersonCode>00000000000</PersonCode><Person>TestDP AŠĶŪO</Person><Code>100</Code><SignatureData><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>TXvVCF+1mt4MzkKoPSN4fG5/CpDXG1ME5BABCVs7Izg=</DigestValue></Reference></SignedInfo><SignatureValue>oZlsB8TLPni8w7KYtvsXUHpQySU1S1FbGdKrcKHMHOHLcBdz7bpETmLUjmrX4/JcRpZNvSHcq26xQgR+iacdaHDTxf9WzT3yFj9yLN7+XfKScc0H88dNBc3Hhv1IVCbt1GhkPJH7/w8B9yqfndS9vK2pRAyly/ZWvOvpRVuxst9ak75qFFO3k9XmTLQ2t4T8SCCW3EmgPOkV53utUtYo1SMIu2FF/CY1w5cjlZNFWRk0oCPMLAqXYMkVICuWnZJm9QTkHAblMtWneMO/uXsk6i2EgYkvaFWgtG5yiv3oqzFDaMYujgsgthPVs/DJmlWVFby+sqBtHc99VbDqbtP7+Q==</SignatureValue><KeyInfo><X509Data><X509SubjectName>/CN=DNBTEST/C=LV</X509SubjectName><X509Certificate>MIIDQjCCAiqgAwIBAgIJAJ5auG0KG8WMMA0GCSqGSIb3DQEBCwUAMB8xEDAOBgNVBAMTB0ROQlRFU1QxCzAJBgNVBAYTAkxWMB4XDTE3MDQwMzEwMDQzM1oXDTM3MDMyOTEwMDQzM1owHzEQMA4GA1UEAxMHRE5CVEVTVDELMAkGA1UEBhMCTFYwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDMRYJ0rKoiMbUDxiiXT0xaf8yOMu59m5DFe1A5I/1X9IZCaVEMXcd7ZJoovupOU340n2Kq5ez8zeS3mLY3WK+78MFIysc9nM7/MrTB2KYVaEnpzgN0c9MkiUq8G7LTtcLCbK/eEYmXf4vQIAXwHr6JnP7+sPd7XZhgTNbeugxyqL9Nj1zzLUBOH2v1/PzFH2KnSe/srCSb/PQs+YPpNvx8nWu4FY9ES09idp59hKnWS1M5SRWKYrc3YhLYDinV3Tjwe0uSGJIC4DNijP/QgkZ6TSIiSOuaTIQofTkFxT9r32SCTjm8oLzK6w8dvPmx2e9Q9urfD99jmiLh7N7hII7TAgMBAAGjgYAwfjAdBgNVHQ4EFgQU3vSU9SHIDGRYCE/bfS9Y27kPKuowTwYDVR0jBEgwRoAU3vSU9SHIDGRYCE/bfS9Y27kPKuqhI6QhMB8xEDAOBgNVBAMTB0ROQlRFU1QxCzAJBgNVBAYTAkxWggkAnlq4bQobxYwwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEApoS7dHifbvMluHL9ypLgJ+SVr/RaAYy8WYE9lfK7CBX0cLzn4pxZm69WpWqp3qB4FxEQS2PNt6TAwexNUeWkKUrMxdnSRRw5gnMM0ELNpWd/xWvu3MHZfR0whfyQyweipttgcaCOMQoRH/DS2HeS3GcRk5ljHzRhavqqgnLY8WZ/YGtnBqFlanMzF2dfWQqld/73S0v9ygwKaC+SwVHIQ8XwgZkwxM3MxyXOuE4sx5p+KaQ7n/aRRsebEZhMUzYXd0+ekN8cNjefBmCJlkV+VxeZwo7s97A4qYMku6Ac3Zji8SUi+Qz9RD0qE8Sjrn8obEY8rDfkGoPZf+ygH4MkOA==</X509Certificate></X509Data></KeyInfo></Signature></SignatureData></Amai></Extension></Header></FIDAVISTA>
      XML
    end

    # 12:00:00 in Riga, where summer time (UTC+3) is in force
    let(:now){ Time.utc(2026, 7, 1, 9, 0, 0) }
    let(:success_fields) do
      '<Language>LV</Language><PersonCode>00000000000</PersonCode><Person>TestDP AŠĶŪO</Person><Code>100</Code>'
    end

    before do
      allow(Time).to receive(:now).and_return(now)
    end

    # Starts a login and returns the RequestUID sent to the bank in the AUTHREQ.
    def start_login
      post(
        '/auth/citadele',
        {},
        'rack.session' => {csrf: token},
        'HTTP_X_CSRF_TOKEN' => token
      )
      xmldata = last_response.body.match(/name="xmldata" type="hidden" value="([^"]*)"/)[1]
      doc = Nokogiri::XML(xmldata.gsub('&quot;','"'))
      doc.remove_namespaces!
      doc.xpath("//RequestUID").text
    end

    # Bank timestamps are Riga local time; the examples below are in summer time.
    def summer_timestamp(time)
      (time.getutc + 3 * 60 * 60).strftime('%Y%m%d%H%M%S%L')
    end

    # An AUTHRESP signed with the response key, the way the bank signs it.
    def signed_response(request_uid:, timestamp: summer_timestamp(now), fields: success_fields)
      unsigned_xml = <<~XML
      <?xml version="1.0" encoding="UTF-8"?><FIDAVISTA xmlns="http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2 http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-2/fidavista.xsd"><Header><Timestamp>#{timestamp}</Timestamp><From>10000</From><Extension><Amai xmlns="http://online.citadele.lv/XMLSchemas/amai/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://online.citadele.lv/XMLSchemas/amai/ http://online.citadele.lv/XMLSchemas/amai/amai.xsd"><Request>AUTHRESP</Request><RequestUID>#{request_uid}</RequestUID><Version>5.0</Version>#{fields}<SignatureData><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue></DigestValue></Reference></SignedInfo><SignatureValue></SignatureValue><KeyInfo><X509Data><X509SubjectName>/CN=example.org</X509SubjectName></X509Data></KeyInfo></Signature></SignatureData></Amai></Extension></Header></FIDAVISTA>
      XML
      Xmldsig::SignedDocument.new(unsigned_xml).sign(OpenSSL::PKey.read(RESPONSE_KEY))
    end

    # Adds elements inside the Signature element, which the signature does not cover.
    def with_unsigned_fields(xmldata, fields)
      tampered = xmldata.sub('</KeyInfo>', %(</KeyInfo><Object><Extra xmlns="">#{fields}</Extra></Object>))
      expect(tampered).not_to eq(xmldata)
      expect_valid_signature(tampered)
      tampered
    end

    # Moves the Signature element in front of the signed fields.
    def with_signature_first(xmldata)
      signature = xmldata[/<Signature .*<\/Signature>/m]
      moved = xmldata.sub(signature, '').sub('<Header>', "#{signature}<Header>")
      expect(moved.index('<Signature ')).to be < moved.index('<Header>')
      expect_valid_signature(moved)
      moved
    end

    def expect_valid_signature(xmldata)
      certificate = OpenSSL::X509::Certificate.new(PUBLIC_CRT)
      expect(Xmldsig::SignedDocument.new(xmldata).validate(certificate)).to be(true)
    end

    def post_to_callback_path(xmldata, session = nil)
      env = session ? {'rack.session' => session} : {}
      post '/auth/citadele/callback', {xmldata: xmldata}, env
    end

    def expect_failure(message)
      expect(last_response.status).to eq(302)
      expect(last_response.headers['Location']).to eq("/auth/failure?message=#{message}&strategy=citadele")
      expect(last_request.env['omniauth.auth']).to be_nil
    end

    context 'with valid response' do
      before do
        post_to_callback_path signed_response(request_uid: start_login)
      end

      it 'sets the correct uid value in the auth hash' do
        expect(auth_hash.uid).to eq('000000-00000')
      end

      it 'sets the correct info.full_name value in the auth hash' do
        expect(auth_hash.info.full_name).to eq('TestDP AŠĶŪO')
      end
    end

    context 'with a response that does not belong to the login in this session' do
      it 'detects the RequestUID of another login' do
        start_login
        post_to_callback_path signed_response(request_uid: '9209d453-6486-407f-9a5a-522b00e59ced')
        expect_failure('invalid_response_request_uid_err')
      end

      it 'detects a response without a RequestUID' do
        start_login
        post_to_callback_path signed_response(request_uid: '')
        expect_failure('invalid_response_request_uid_err')
      end

      it 'detects a response in a session that has not started a login' do
        request_uid = start_login
        clear_cookies
        post_to_callback_path signed_response(request_uid: request_uid)
        expect_failure('invalid_response_request_uid_err')
      end

      it 'detects a response that has been used already' do
        xmldata = signed_response(request_uid: start_login)
        post_to_callback_path xmldata
        expect(auth_hash.uid).to eq('000000-00000')

        post_to_callback_path xmldata
        expect_failure('invalid_response_request_uid_err')
      end

      it 'accepts one response per login, whatever the outcome of the first' do
        request_uid = start_login
        post_to_callback_path signed_response(request_uid: '9209d453-6486-407f-9a5a-522b00e59ced')
        expect_failure('invalid_response_request_uid_err')

        post_to_callback_path signed_response(request_uid: request_uid)
        expect_failure('invalid_response_request_uid_err')
      end

      it 'accepts the response of the latest login only' do
        first_request_uid = start_login
        second_request_uid = start_login
        expect(second_request_uid).not_to eq(first_request_uid)

        post_to_callback_path signed_response(request_uid: first_request_uid)
        expect_failure('invalid_response_request_uid_err')
      end

      it 'detects the response of 2017, which has another RequestUID' do
        start_login
        post_to_callback_path response_xmldata
        expect_failure('invalid_response_request_uid_err')
      end

      it 'detects the response of 2017 in a session that has not started a login' do
        post_to_callback_path response_xmldata
        expect_failure('invalid_response_request_uid_err')
      end
    end

    context 'with a response that is not current' do
      it 'detects the response of 2017, even with its RequestUID in the session' do
        post_to_callback_path response_xmldata, 'omniauth.citadele.request_uid' => '9209d453-6486-407f-9a5a-522b00e59ced'
        expect_failure('invalid_response_timestamp_err')
      end

      it 'accepts a Timestamp that is max_response_age old' do
        post_to_callback_path signed_response(request_uid: start_login, timestamp: summer_timestamp(now - 300))
        expect(auth_hash.uid).to eq('000000-00000')
      end

      it 'detects a Timestamp that is older than max_response_age' do
        post_to_callback_path signed_response(request_uid: start_login, timestamp: summer_timestamp(now - 301))
        expect_failure('invalid_response_timestamp_err')
      end

      it 'accepts a Timestamp that is max_response_age ahead' do
        post_to_callback_path signed_response(request_uid: start_login, timestamp: summer_timestamp(now + 300))
        expect(auth_hash.uid).to eq('000000-00000')
      end

      it 'detects a Timestamp that is more than max_response_age ahead' do
        post_to_callback_path signed_response(request_uid: start_login, timestamp: summer_timestamp(now + 301))
        expect_failure('invalid_response_timestamp_err')
      end

      it 'detects a Timestamp that is the current time in UTC, not in Riga' do
        post_to_callback_path signed_response(request_uid: start_login, timestamp: '20260701090000000')
        expect_failure('invalid_response_timestamp_err')
      end

      ['', 'yyyymmddhhmmssxxx', '2026070112000000', '202607011200000000', '20260231120000000',
       '20260701126000000', '2026-07-01T12:00:00'].each do |timestamp|
        it "detects the unparseable Timestamp #{timestamp.inspect}" do
          post_to_callback_path signed_response(request_uid: start_login, timestamp: timestamp)
          expect_failure('invalid_response_timestamp_err')
        end
      end

      context 'in winter' do
        # 12:00:00 in Riga, where standard time (UTC+2) is in force
        let(:now){ Time.utc(2026, 12, 21, 10, 0, 0) }

        it 'accepts a current Timestamp' do
          post_to_callback_path signed_response(request_uid: start_login, timestamp: '20261221120000000')
          expect(auth_hash.uid).to eq('000000-00000')
        end

        it 'detects a Timestamp that is an hour old' do
          post_to_callback_path signed_response(request_uid: start_login, timestamp: '20261221110000000')
          expect_failure('invalid_response_timestamp_err')
        end
      end

      context 'with custom max_response_age' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Citadele, PRIVATE_KEY, PRIVATE_CRT, PUBLIC_CRT, 'MY_FROM',
            max_response_age: 900)
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        it 'accepts a Timestamp within it' do
          post_to_callback_path signed_response(request_uid: start_login, timestamp: summer_timestamp(now - 900))
          expect(auth_hash.uid).to eq('000000-00000')
        end

        it 'detects a Timestamp outside it' do
          post_to_callback_path signed_response(request_uid: start_login, timestamp: summer_timestamp(now - 901))
          expect_failure('invalid_response_timestamp_err')
        end
      end
    end

    context 'with a response code other than 100' do
      ['201', '203', '400', '1000', '10', ' 100', '100 200'].each do |code|
        it "detects code #{code.inspect}" do
          fields = "<Code>#{code}</Code><Message>message</Message>"
          post_to_callback_path signed_response(request_uid: start_login, fields: fields)
          expect_failure('unsupported_response_code')
        end
      end

      it 'detects a response without a code' do
        fields = '<Language>LV</Language><PersonCode>00000000000</PersonCode><Person>TestDP AŠĶŪO</Person>'
        post_to_callback_path signed_response(request_uid: start_login, fields: fields)
        expect_failure('unsupported_response_code')
      end
    end

    context 'with elements that the signature does not cover' do
      let(:unsigned_fields) do
        '<Code>100</Code><PersonCode>11111111111</PersonCode><Person>Another Person</Person>'
      end

      it 'takes the code of a cancelled login from the signed content' do
        xmldata = signed_response(request_uid: start_login, fields: '<Code>200</Code><Message>cancelled</Message>')
        post_to_callback_path with_unsigned_fields(xmldata, unsigned_fields)
        expect_failure('authentication_cancelled_error')
      end

      it 'takes the code of a failed login from the signed content' do
        xmldata = signed_response(request_uid: start_login, fields: '<Code>201</Code><Message>failed</Message>')
        post_to_callback_path with_unsigned_fields(xmldata, unsigned_fields)
        expect_failure('unsupported_response_code')
      end

      it 'does not take a code from them when the signed content has none' do
        xmldata = signed_response(request_uid: start_login, fields: '<Message>failed</Message>')
        post_to_callback_path with_unsigned_fields(xmldata, unsigned_fields)
        expect_failure('unsupported_response_code')
      end

      it 'takes the person from the signed content' do
        xmldata = signed_response(request_uid: start_login)
        post_to_callback_path with_unsigned_fields(xmldata, unsigned_fields)
        expect(auth_hash.uid).to eq('000000-00000')
        expect(auth_hash.info.full_name).to eq('TestDP AŠĶŪO')
      end

      it 'takes the person from the signed content when the signature comes first' do
        xmldata = signed_response(request_uid: start_login)
        post_to_callback_path with_signature_first(with_unsigned_fields(xmldata, unsigned_fields))
        expect(auth_hash.uid).to eq('000000-00000')
        expect(auth_hash.info.full_name).to eq('TestDP AŠĶŪO')
      end

      it 'takes the code from the signed content when the signature comes first' do
        xmldata = signed_response(request_uid: start_login, fields: '<Code>200</Code><Message>cancelled</Message>')
        post_to_callback_path with_signature_first(with_unsigned_fields(xmldata, unsigned_fields))
        expect_failure('authentication_cancelled_error')
      end

      it 'takes the RequestUID from the signed content' do
        request_uid = start_login
        xmldata = signed_response(request_uid: '')
        post_to_callback_path with_unsigned_fields(xmldata, "<RequestUID>#{request_uid}</RequestUID>")
        expect_failure('invalid_response_request_uid_err')
      end

      it 'takes the Timestamp from the signed content' do
        xmldata = signed_response(request_uid: start_login, timestamp: '')
        post_to_callback_path with_unsigned_fields(xmldata, "<Timestamp>#{summer_timestamp(now)}</Timestamp>")
        expect_failure('invalid_response_timestamp_err')
      end
    end

    context 'with a field that occurs more than once' do
      it 'detects a second PersonCode' do
        fields = success_fields.sub('<Person>', '<PersonCode>11111111111</PersonCode><Person>')
        post_to_callback_path signed_response(request_uid: start_login, fields: fields)
        expect_failure('invalid_response_format_err')
      end

      it 'detects a second Code' do
        post_to_callback_path signed_response(request_uid: start_login, fields: "#{success_fields}<Code>100</Code>")
        expect_failure('invalid_response_format_err')
      end

      it 'detects a second RequestUID' do
        request_uid = start_login
        fields = "<RequestUID>#{request_uid}</RequestUID>#{success_fields}"
        post_to_callback_path signed_response(request_uid: request_uid, fields: fields)
        expect_failure('invalid_response_format_err')
      end
    end

    context 'with a field that is not in its place' do
      it 'does not take a person from elsewhere in the document' do
        fields = '<Code>100</Code><Details><PersonCode>11111111111</PersonCode><Person>Another Person</Person></Details>'
        strategy = OmniAuth::Strategies::Citadele.new(nil)
        response_data = strategy.parse_response(signed_response(request_uid: 'uid', fields: fields))
        expect(response_data).to include(person_code: '', person: '', code: '100', request_uid: 'uid', request: 'AUTHRESP')
      end
    end

    context 'with non-existant public key file' do
      let(:app){ Rack::Builder.new do |b|
        b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
        b.use(OmniAuth::Strategies::Citadele, PRIVATE_KEY, PRIVATE_CRT, 'missing-public-key-file.pem' )
        b.run lambda{|env| [404, {}, ['Not Found']]}
      end.to_app }

      it 'redirects to /auth/failure with appropriate query params' do
        post '/auth/citadele/callback' # Params are not important, because we're testing public key loading
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq('/auth/failure?message=public_crt_load_err&strategy=citadele')
      end
    end

    context 'with invalid response' do
      it 'detects code 200' do
        post '/auth/citadele/callback', xmldata: response_xmldata.gsub('<Code>100</Code', '<Code>200</Code')
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq('/auth/failure?message=authentication_cancelled_error&strategy=citadele')
      end

      it 'detects code 200 in a signed response to the login in this session' do
        request_uid = start_login
        post_to_callback_path signed_response(request_uid: request_uid, fields: '<Code>200</Code><Message>cancelled</Message>')
        expect_failure('authentication_cancelled_error')

        post_to_callback_path signed_response(request_uid: request_uid)
        expect_failure('invalid_response_request_uid_err')
      end

      it 'detects code 300' do
        error_msg = 'system_error_300'
        xmldata = response_xmldata.gsub('<Code>100</Code', "<Code>300</Code><Message>#{error_msg}</Message>")
        post '/auth/citadele/callback', xmldata: xmldata
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq("/auth/failure?message=#{error_msg}&strategy=citadele")
      end

      it 'detects unsupported response request' do
        xmldata = response_xmldata.gsub('<Request>AUTHRESP</Request', '<Request>AUTHRESP1</Request')
        post '/auth/citadele/callback', xmldata: xmldata
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_request&strategy=citadele')
      end

      it 'detects invalid response signature err' do
        xmldata = response_xmldata.gsub(/<SignatureValue>.{6}/, '<SignatureValue>xxyyzz')
        post '/auth/citadele/callback', xmldata: xmldata
        expect(last_response.status).to eq(302)
        expect(last_response.headers['Location']).to eq('/auth/failure?message=invalid_response_signature_err&strategy=citadele')
      end
    end
  end
end
