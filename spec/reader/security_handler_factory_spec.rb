# typed: false
# coding: utf-8

describe PDF::Reader::SecurityHandlerFactory do
  describe ".key_length" do
    def key_length(encrypt)
      PDF::Reader::SecurityHandlerFactory.key_length(encrypt)
    end

    def version4(filter)
      { V: 4, StmF: :StdCF, StrF: :StdCF, CF: { StdCF: filter } }
    end

    it "returns the Length" do
      expect(key_length(V: 2, Length: 128)).to eq(128)
      expect(key_length(version4(CFM: :V2, Length: 16).merge(Length: 48))).to eq(48)
    end

    it "defaults to 40 bits before version 4" do
      expect(key_length(V: 1)).to eq(40)
      expect(key_length(V: 2)).to eq(40)
    end

    it "uses the length of the crypt filter in version 4, in bytes or bits" do
      expect(key_length(version4(CFM: :V2, Length: 5))).to eq(40)
      expect(key_length(version4(CFM: :V2, Length: 16))).to eq(128)
      expect(key_length(version4(CFM: :V2, Length: 128))).to eq(128)
    end

    it "defaults to 128 bits in version 4" do
      expect(key_length(version4(CFM: :V2))).to eq(128)
      expect(key_length(version4(CFM: :AESV2))).to eq(128)
    end
  end
end
