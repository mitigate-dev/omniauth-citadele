require 'spec_helper'
require 'tzinfo'

describe OmniAuth::Strategies::Citadele::RigaTime do
  shared_examples 'Riga time' do
    describe '.utc_offset' do
      it 'is UTC+2 in winter' do
        expect(described_class.utc_offset(Time.utc(2026, 12, 21, 10, 0, 0))).to eq(7200)
      end

      it 'is UTC+3 in summer' do
        expect(described_class.utc_offset(Time.utc(2026, 7, 1, 9, 0, 0))).to eq(10800)
      end

      it 'changes to summer time at 01:00 UTC on the last Sunday of March' do
        expect(described_class.utc_offset(Time.utc(2026, 3, 29, 0, 59, 59))).to eq(7200)
        expect(described_class.utc_offset(Time.utc(2026, 3, 29, 1, 0, 0))).to eq(10800)
      end

      it 'changes to standard time at 01:00 UTC on the last Sunday of October' do
        expect(described_class.utc_offset(Time.utc(2026, 10, 25, 0, 59, 59))).to eq(10800)
        expect(described_class.utc_offset(Time.utc(2026, 10, 25, 1, 0, 0))).to eq(7200)
      end

      it 'takes the instant, not the zone of the given time' do
        expect(described_class.utc_offset(Time.new(2026, 7, 1, 4, 0, 0, '-05:00'))).to eq(10800)
      end
    end

    describe '.parse_timestamp' do
      it 'reads a winter timestamp as UTC+2' do
        expect(described_class.parse_timestamp('20261221120000000')).to eq([Time.utc(2026, 12, 21, 10, 0, 0)])
      end

      it 'reads a summer timestamp as UTC+3' do
        expect(described_class.parse_timestamp('20260701120000000')).to eq([Time.utc(2026, 7, 1, 9, 0, 0)])
      end

      it 'reads the timestamp of the 2017 response' do
        expect(described_class.parse_timestamp('20170502115836000')).to eq([Time.utc(2017, 5, 2, 8, 58, 36)])
      end

      it 'keeps the milliseconds' do
        expect(described_class.parse_timestamp('20260701120000123')).to eq([Time.utc(2026, 7, 1, 9, 0, 0, 123_000)])
      end

      it 'returns times in UTC' do
        expect(described_class.parse_timestamp('20260701120000000').first).to be_utc
      end

      it 'crosses midnight' do
        expect(described_class.parse_timestamp('20270101003000000')).to eq([Time.utc(2026, 12, 31, 22, 30, 0)])
      end

      it 'reads the last moments before and the first after the change to summer time' do
        expect(described_class.parse_timestamp('20260329025959999')).to eq([Time.utc(2026, 3, 29, 0, 59, 59, 999_000)])
        expect(described_class.parse_timestamp('20260329040000000')).to eq([Time.utc(2026, 3, 29, 1, 0, 0)])
      end

      it 'has no instant for the hour that is skipped when summer time starts' do
        expect(described_class.parse_timestamp('20260329030000000')).to eq([])
        expect(described_class.parse_timestamp('20260329033000000')).to eq([])
        expect(described_class.parse_timestamp('20260329035959999')).to eq([])
      end

      it 'has two instants for the hour that repeats when summer time ends' do
        expect(described_class.parse_timestamp('20261025033000000')).to eq(
          [Time.utc(2026, 10, 25, 0, 30, 0), Time.utc(2026, 10, 25, 1, 30, 0)]
        )
      end

      it 'has one instant right before and right after the repeated hour' do
        expect(described_class.parse_timestamp('20261025025959999')).to eq([Time.utc(2026, 10, 24, 23, 59, 59, 999_000)])
        expect(described_class.parse_timestamp('20261025040000000')).to eq([Time.utc(2026, 10, 25, 2, 0, 0)])
      end

      it 'accepts 29 February in a leap year only' do
        expect(described_class.parse_timestamp('20280229120000000')).to eq([Time.utc(2028, 2, 29, 10, 0, 0)])
        expect(described_class.parse_timestamp('20260229120000000')).to eq([])
      end

      [nil, '', 'yyyymmddhhmmssxxx', '2026070112000000', '202607011200000000', '20260701120000000 ',
       "20260701120000000\n", '20260231120000000', '20261301120000000', '20260700120000000',
       '20260701240000000', '20260701126000000', '20260701120060000', '2026-07-01T12:00:00',
       '20260701120000+03', 20260701120000000.0].each do |value|
        it "has no instant for #{value.inspect}" do
          expect(described_class.parse_timestamp(value)).to eq([])
        end
      end
    end
  end

  context 'with TZInfo' do
    it 'takes the offset from TZInfo' do
      expect(described_class.tzinfo_utc_offset(Time.utc(2026, 7, 1, 9, 0, 0))).to eq(10800)
      expect(described_class.tzinfo_utc_offset(Time.utc(2026, 12, 21, 10, 0, 0))).to eq(7200)
    end

    include_examples 'Riga time'
  end

  context 'without TZInfo' do
    before do
      hide_const('TZInfo')
    end

    it 'does not take the offset from TZInfo' do
      expect(described_class.tzinfo_utc_offset(Time.utc(2026, 7, 1, 9, 0, 0))).to be_nil
    end

    include_examples 'Riga time'
  end

  context 'with TZInfo that has no data for Riga' do
    before do
      allow(TZInfo::Timezone).to receive(:get).and_raise(TZInfo::InvalidTimezoneIdentifier)
    end

    include_examples 'Riga time'
  end

  describe '.eu_rule_utc_offset' do
    it 'agrees with TZInfo for every hour of 2017 to 2037' do
      riga = TZInfo::Timezone.get('Europe/Riga')
      time = Time.utc(2017, 1, 1)
      stop = Time.utc(2038, 1, 1)
      differences = []
      while time < stop
        expected = riga.period_for_utc(time).utc_total_offset
        differences << time if described_class.eu_rule_utc_offset(time) != expected
        time += 3600
      end
      expect(differences).to eq([])
    end

    it 'agrees with TZInfo in the seconds around every change of 2017 to 2037' do
      riga = TZInfo::Timezone.get('Europe/Riga')
      differences = []
      (2017..2037).each do |year|
        [3, 10].each do |month|
          change = described_class.last_sunday_0100_utc(year, month)
          [change - 1, change, change + 1].each do |time|
            expected = riga.period_for_utc(time).utc_total_offset
            differences << time if described_class.eu_rule_utc_offset(time) != expected
          end
        end
      end
      expect(differences).to eq([])
    end
  end
end
