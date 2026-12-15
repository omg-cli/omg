# frozen_string_literal: true

require "rubygems"
require "json"

action, name, target, encoded = ARGV
if action == "resolve"
  require "rubygems/resolver"
  require "rubygems/remote_fetcher"
  requirement = Gem::Dependency.new(name, "= #{target}")
  set = Gem::Resolver::APISet.new("https://index.rubygems.org/info/")
  requests = Gem::Resolver.new([requirement], set).resolve
  puts JSON.generate(requests.map { |r| {name: r.name, version: r.version.to_s, platform: r.spec.platform.to_s} })
  exit
end

abort "Unknown gem installation action" unless action == "install"
require "digest"
require "net/http"
require "rubygems/installer"
require "rubygems/package"

# The caller has admitted every coordinate in this graph. All network paths
# are derived from validated components under the same TLS registry origin.
def registry_get(path, limit)
  uri = URI("https://rubygems.org#{path}")
  body = +"".b
  Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 15, read_timeout: 30) do |http|
    http.request(Net::HTTP::Get.new(uri)) do |response|
      abort "RubyGems returned HTTP #{response.code} for #{path}" unless response.is_a?(Net::HTTPOK)
      response.read_body do |chunk|
        abort "RubyGems response exceeds limit" if body.bytesize + chunk.bytesize > limit
        body << chunk
      end
    end
  end
  body
end

graph = JSON.parse(encoded)
versions = graph.to_h { |g| [g.fetch("name"), Gem::Version.new(g.fetch("version"))] }
receipts = []
archive_bytes = 0
archives = graph.map do |g|
  n, v, p = g.values_at("name", "version", "platform")
  meta = JSON.parse(registry_get("/api/v2/rubygems/#{n}/versions/#{v}.json?platform=#{p}", 2 << 20))
  abort "Registry coordinate mismatch" unless meta.values_at("name", "version", "platform") == [n, v, p]
  filename = "#{n}-#{v}#{p == "ruby" ? "" : "-#{p}"}.gem"
  bytes = registry_get("/downloads/#{filename}", 64 << 20)
  archive_bytes += bytes.bytesize
  abort "RubyGems dependency graph exceeds archive budget" if archive_bytes > (512 << 20)
  sha = Digest::SHA256.hexdigest(bytes)
  abort "Gem digest mismatch for #{filename}" unless sha == meta.fetch("sha")
  File.binwrite(filename, bytes)
  package = Gem::Package.new(filename)
  package.verify
  spec = package.spec
  abort "Gem identity mismatch" unless [spec.name, spec.version.to_s, spec.platform.to_s] == [n, v, p]
  abort "Incompatible Ruby or RubyGems" unless spec.required_ruby_version.satisfied_by?(Gem.ruby_version) &&
    spec.required_rubygems_version.satisfied_by?(Gem.rubygems_version)
  spec.runtime_dependencies.each do |dep|
    abort "Unreviewed dependency of #{n}: #{dep}" unless versions.key?(dep.name) && dep.match?(dep.name, versions.fetch(dep.name))
  end
  abort "Gem has installation hooks or native extensions" unless spec.extensions.empty? &&
    spec.files.none? { |file| File.basename(file).match?(/\Arubygems_plugin\./) }
  abort "Invalid gem executable directory" unless spec.bindir.to_s.split("/", -1).all? { |part| /\A[[:alnum:]_-][[:alnum:]_.-]*\z/.match?(part) } || spec.executables.empty?
  abort "Invalid gem executable path" unless spec.executables.all? { |exe| /\A[a-zA-Z0-9_+.-]+\z/.match?(exe) && !exe.start_with?(".") }
  receipts << g.merge("sha256" => sha)
  [filename, spec]
end

# Install only the files verified above. No remote resolution or installer
# hooks from the user's gem home participate in this phase.
Gem.use_paths(target, [target])
wrappers = File.join(Dir.pwd, "wrappers")
Dir.mkdir(wrappers)
archives.each do |filename, _spec|
  Gem::Installer.at(filename, install_dir: target, bin_dir: wrappers, ignore_dependencies: true,
                    wrappers: true, document: []).install
end
root = archives.map(&:last).find { |spec| spec.name == name }
bin = File.join(target, "bin")
Dir.mkdir(bin) unless File.directory?(bin)
root.executables.each do |exe|
  path = File.join(bin, exe)
  File.open(path, "wx", 0o755) do |f|
    f.puts "#!#{Gem.ruby}", 'require "rubygems"',
           'prefix = File.expand_path("..", File.dirname(File.realpath(__FILE__)))',
           'Gem.use_paths(prefix, [prefix])',
           "load Gem.activate_bin_path(#{name.dump}, #{exe.dump}, #{("= " + root.version.to_s).dump})"
  end
end
File.write(File.join(target, ".omg-package-advisory-review.json"), JSON.pretty_generate(receipts))
