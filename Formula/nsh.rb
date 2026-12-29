class Nsh < Formula
  desc "Post-quantum, carrier-agile drop-in successor to SSH"
  homepage "https://github.com/CIYAhq/nsh"
  version "1.0.0"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-macos-aarch64", using: :nounzip
      sha256 "807f47a7990cf36b5f9c4a10794b18729da737ffd2cb42665d098c4456b8f1f7"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-macos-aarch64", using: :nounzip
        sha256 "12541df7588b1537f5bbb40c96a9a7e88737ea90c6fc0176d7e690f320f411ae"
      end
    end

    on_intel do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-macos-x86_64", using: :nounzip
      sha256 "4b1c2c008c6cb66c33217bca9593de170a20ec72581ff8547b0ab5a2384c44d0"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-macos-x86_64", using: :nounzip
        sha256 "dc05337f462a5afe50bd238a5a074c71277c306776c3a67874203c795ab9d6e6"
      end
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-linux-aarch64", using: :nounzip
      sha256 "cc50d114beb34ed5f1705f3b9998b9f46b8a9afca83e96ce8f8dafb2a697b9a6"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-linux-aarch64", using: :nounzip
        sha256 "a0b78b4d1621e55c29357de75904507ece64ad324287a82f7371c2d02d43606c"
      end
    end

    on_intel do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-linux-x86_64", using: :nounzip
      sha256 "28fbb1aa3282c8df55ba3cbd7e9b15ae333b7a9b72d9bd78132abc63477f952a"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-linux-x86_64", using: :nounzip
        sha256 "38e1466dc9ddc53d0b6b02259a74a72af7c0ddc17ea7c308293c35663908b8ac"
      end
    end
  end

  def install
    os = OS.mac? ? "macos" : "linux"
    arch = Hardware::CPU.arm? ? "aarch64" : "x86_64"
    suffix = "#{os}-#{arch}"

    bin.install "nsh-#{suffix}" => "nsh"
    resource("nshd").stage do
      bin.install "nshd-#{suffix}" => "nshd"
    end

    generate_completions_from_executable(bin/"nsh", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nsh --version")
    assert_match version.to_s, shell_output("#{bin}/nshd --version")
  end
end
