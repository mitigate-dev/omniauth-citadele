require 'date'

module OmniAuth
  module Strategies
    class Citadele
      # Converts the bank's "YYYYMMDDhhmmssSSS" timestamps, which carry no UTC
      # offset and are local time in Riga, into instants.
      #
      # TZInfo is used when the application has loaded it. Without it the EU
      # summer time rule is applied: EET (UTC+2), and EEST (UTC+3) from 01:00 UTC
      # on the last Sunday of March until 01:00 UTC on the last Sunday of October.
      module RigaTime
        ZONE = 'Europe/Riga'
        EET = 2 * 60 * 60
        EEST = 3 * 60 * 60
        FORMAT = /\A(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{3})\z/

        module_function

        # Instants (UTC) that a timestamp can denote: one for most values, two
        # in the hour that repeats when summer time ends, none when the value
        # is malformed or names a local time that does not exist.
        def parse_timestamp(value)
          match = FORMAT.match(value.to_s)
          return [] unless match

          year, month, day, hour, minute, second, millisecond = match.captures.map(&:to_i)
          return [] unless Date.valid_civil?(year, month, day)
          return [] unless hour < 24 && minute < 60 && second < 60

          wall_clock = Time.utc(year, month, day, hour, minute, second, millisecond * 1000)
          [EEST, EET].map { |offset| [wall_clock - offset, offset] }
                     .select { |instant, offset| utc_offset(instant) == offset }
                     .map(&:first)
        end

        # Offset of Riga local time from UTC, in seconds, at the given instant.
        def utc_offset(time)
          tzinfo_utc_offset(time) || eu_rule_utc_offset(time)
        end

        def tzinfo_utc_offset(time)
          return nil unless defined?(::TZInfo::Timezone)

          ::TZInfo::Timezone.get(ZONE).period_for_utc(time.getutc).utc_total_offset
        rescue StandardError
          nil
        end

        def eu_rule_utc_offset(time)
          time = time.getutc
          summer_time = time >= last_sunday_0100_utc(time.year, 3) &&
                        time < last_sunday_0100_utc(time.year, 10)
          summer_time ? EEST : EET
        end

        def last_sunday_0100_utc(year, month)
          last_day = Date.new(year, month, -1)
          Time.utc(year, month, last_day.day - last_day.wday, 1)
        end
      end
    end
  end
end
