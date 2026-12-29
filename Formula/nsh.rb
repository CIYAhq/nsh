class Nsh < Formula
  desc "Post-quantum, carrier-agile drop-in successor to SSH"
  homepage "https://github.com/CIYAhq/nsh"
  version "1.0.0"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-macos-aarch64", using: :nounzip
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-macos-aarch64", using: :nounzip
        sha256 "0000000000000000000000000000000000000000000000000000000000000000"
      end
    end

    on_intel do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-macos-x86_64", using: :nounzip
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-macos-x86_64", using: :nounzip
        sha256 "0000000000000000000000000000000000000000000000000000000000000000"
      end
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-linux-aarch64", using: :nounzip
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-linux-aarch64", using: :nounzip
        sha256 "0000000000000000000000000000000000000000000000000000000000000000"
      end
    end

    on_intel do
      url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nsh-linux-x86_64", using: :nounzip
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"

      resource "nshd" do
        url "https://github.com/CIYAhq/nsh/releases/download/v1.0.0/nshd-linux-x86_64", using: :nounzip
        sha256 "0000000000000000000000000000000000000000000000000000000000000000"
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
