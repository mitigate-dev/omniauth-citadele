require 'omniauth'
require 'base64'
require 'xmldsig'
require 'omniauth/strategies/citadele/riga_time'

module OmniAuth
  module Strategies
    class Citadele
      include OmniAuth::Strategy

      PRODUCTION_ENDPOINT = 'https://online.citadele.lv/amai/start.htm'
      TEST_ENDPOINT = 'https://astra.citadele.lv/amai/start.htm'

      AUTH_REQUEST = 'AUTHREQ'
      AUTH_VERSION = '5.0'

      REQUEST_UID_SESSION_KEY = 'omniauth.citadele.request_uid'

      AMAI_PATH = '/FIDAVISTA/Header/Extension/Amai'
      RESPONSE_FIELDS = {
        timestamp: '/FIDAVISTA/Header/Timestamp',
        from: '/FIDAVISTA/Header/From',
        request: "#{AMAI_PATH}/Request",
        request_uid: "#{AMAI_PATH}/RequestUID",
        version: "#{AMAI_PATH}/Version",
        language: "#{AMAI_PATH}/Language",
        person_code: "#{AMAI_PATH}/PersonCode",
        person: "#{AMAI_PATH}/Person",
        code: "#{AMAI_PATH}/Code",
        message: "#{AMAI_PATH}/Message"
      }.freeze

      class InvalidResponseError < StandardError; end

      def self.render_nonce?
         defined?(ActionDispatch::ContentSecurityPolicy::Request) != nil
      end
      if render_nonce?
        include ActionDispatch::ContentSecurityPolicy::Request
        delegate :get_header, :set_header, to: :request
      end

      args [:private_key, :private_crt, :public_crt, :from]

      option :private_key, nil
      option :private_crt, nil
      option :public_crt, nil
      option :from, nil

      option :name, 'citadele'
      option :site, PRODUCTION_ENDPOINT

      # Largest accepted difference, in seconds, between the Timestamp of a
      # response and the current time.
      option :max_response_age, 300

      def timestamp
        @timestamp ||= Time.now.strftime("%Y%m%d%H%M%S%3N")
      end

      def request_uid
        @request_uid ||= SecureRandom.uuid
      end

      def return_signed_request_xml(request_data, priv_key)
        unsigned_xml = <<~XML
        <?xml version="1.0" encoding="UTF-8"?>
        <FIDAVISTA xmlns="http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-1 http://ivis.eps.gov.lv/XMLSchemas/100017/fidavista/v1-1/fidavista.xsd">
          <Header>
            <Timestamp>#{request_data[:timestamp]}</Timestamp>
            <From>#{request_data[:from]}</From>
            <Extension>
              <Amai xmlns="http://online.citadele.lv/XMLSchemas/amai/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://online.citadele.lv/XMLSchemas/amai/ http://online.citadele.lv/XMLSchemas/amai/amai.xsd">
                <Request>#{request_data[:request]}</Request>
                <RequestUID>#{request_data[:request_uid]}</RequestUID>
                <Version>#{request_data[:version]}</Version>
                <Language>#{request_data[:language]}</Language>
                <ReturnURL>#{request_data[:return_url]}</ReturnURL>
                <SignatureData>
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
                      <SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
                      <Reference URI="">
                        <Transforms>
                          <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                          <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                        </Transforms>
                        <DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
                        <DigestValue></DigestValue>
                      </Reference>
                    </SignedInfo>
                    <SignatureValue></SignatureValue>
                    <KeyInfo>
                      <X509Data>
                        <X509SubjectName>#{request_data[:x509_subject_name]}</X509SubjectName>
                        <X509Certificate>#{request_data[:x509_certificate]}</X509Certificate>
                      </X509Data>
                    </KeyInfo>
                  </Signature>
                </SignatureData>
              </Amai>
            </Extension>
          </Header>
        </FIDAVISTA>
        XML
        unsigned_xml.gsub!('\n', '')
        unsigned_document = Xmldsig::SignedDocument.new(unsigned_xml)
        unsigned_document.sign(priv_key)
      end

      def parse_response(xml)
        doc = Nokogiri::XML(xml) do |config|
          config.strict.nonet
        end
        doc.remove_namespaces!
        # The signature is computed over the document without the Signature
        # element, so nothing inside that element is read.
        doc.xpath('//Signature').each(&:unlink)
        RESPONSE_FIELDS.each_with_object({}) do |(field, path), data|
          nodes = doc.xpath(path)
          if nodes.size > 1
            raise InvalidResponseError, "#{path} occurs #{nodes.size} times"
          end
          data[field] = nodes.text
        end
      end

      def response_data
        @response_data ||= parse_response(request.params['xmldata'])
      end

      uid do
        response_data[:person_code].dup.insert(6, "-")
      end

      info do
        {
          full_name: response_data[:person]
        }
      end

      extra do
        { raw_info: request.params }
      end

      def callback_phase
        begin
          pub_crt = OpenSSL::X509::Certificate.new(options.public_crt).public_key
        rescue => e
          return fail!(:public_crt_load_err, e)
        end

        # A stored RequestUID is good for one callback, whatever its outcome.
        stored_request_uid = session.delete(REQUEST_UID_SESSION_KEY)

        begin
          response_data
        rescue InvalidResponseError => e
          return fail!(:invalid_response_format_err, e)
        end

        # Code = 100 -> success, 200, 300, 400 -> failure
        case response_data[:code]
        when '200'
          return fail!(:authentication_cancelled_error)
        when '300'
          return fail!(response_data[:message])
        end

        if response_data[:request] != 'AUTHRESP'
          return fail!(:unsupported_response_request)
        end

        xmldsig = Xmldsig::SignedDocument.new(request.params['xmldata'])
        if !xmldsig.validate(pub_crt)
          return fail!(:invalid_response_signature_err)
        end

        if !response_request_uid_matches?(stored_request_uid)
          return fail!(:invalid_response_request_uid_err)
        end

        if !response_timestamp_current?
          return fail!(:invalid_response_timestamp_err)
        end

        if response_data[:code] != '100'
          return fail!(:unsupported_response_code)
        end

        super
      end

      def request_phase
        begin
          priv_key = OpenSSL::PKey::RSA.new(options.private_key)
        rescue => e
          return fail!(:private_key_load_err, e)
        end

        begin
          private_crt = OpenSSL::X509::Certificate.new(options.private_crt)
        rescue => e
          return fail!(:private_crt_load_err, e)
        end

        x509_subject_name = private_crt.subject.to_s
        x509_certificate = private_crt.to_s.gsub(/[-]{5}(BEGIN|END).*?[-]{5}/, '').gsub('\n', '')

        set_locale_from_query_param

        session[REQUEST_UID_SESSION_KEY] = request_uid

        request_data = {
          timestamp: timestamp, # '20170905175959000'
          from: options.from,
          request: AUTH_REQUEST,
          request_uid: request_uid, # '7387bf5b-fa27-4fdd-add6-a6bfb2599f77'
          version: AUTH_VERSION,
          language: resolve_bank_ui_language,
          return_url: callback_url,
          x509_subject_name: x509_subject_name,
          x509_certificate: x509_certificate
        }
        field_value = return_signed_request_xml(request_data, priv_key)
        field_value.gsub!('"', '&quot;')

        form = OmniAuth::Form.new(title: I18n.t('omniauth.citadele.please_wait'), url: options.site)
        form.html "<input id=\"xmldata\" name=\"xmldata\" type=\"hidden\" value=\"#{field_value}\" />"
        form.button I18n.t('omniauth.citadele.click_here_if_not_redirected')

        nonce_attribute = nil
        if self.class.render_nonce?
          nonce_attribute = " nonce='#{escape(content_security_policy_nonce)}'"
        end

        form.instance_variable_set('@html',
          form.to_html.gsub('</form>', "</form><script type=\"text/javascript\"#{nonce_attribute}>document.forms[0].submit();</script>"))
        form.to_response
      end

      private

      # The response has to answer the AUTHREQ issued in this session.
      def response_request_uid_matches?(stored_request_uid)
        response_request_uid = response_data[:request_uid]
        return false unless stored_request_uid.is_a?(String) && !stored_request_uid.empty?
        return false if response_request_uid.empty?

        Rack::Utils.secure_compare(stored_request_uid, response_request_uid)
      end

      # The response Timestamp has to be within max_response_age seconds of now,
      # in either direction.
      def response_timestamp_current?
        max_age = options.max_response_age.to_i
        now = Time.now
        RigaTime.parse_timestamp(response_data[:timestamp]).any? do |instant|
          (now - instant).abs <= max_age
        end
      end

      def set_locale_from_query_param
        locale = request.params['locale']
        if (locale != nil && locale.strip != '' && I18n.locale_available?(locale))
          I18n.locale = locale
        end
      end

      def resolve_bank_ui_language
        case I18n.locale
        when :ru then 'RU'
        when :en then 'EN'
        when :et then 'ET'
        when :lt then 'LT'
        else 'LV'
        end
      end

      def escape(html_attribute_value)
         CGI.escapeHTML(html_attribute_value) unless html_attribute_value.nil?
      end
    end
  end
end
