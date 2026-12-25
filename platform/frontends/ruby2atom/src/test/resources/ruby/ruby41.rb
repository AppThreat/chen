# Ruby 4.1 syntax and core additions.
class Worker
  def initialize(&nil)
  end

  def run(a, &nil)
    a
  end

  def self.build(a, b = 1, *rest, c:, **opts, &nil)
    a
  end

  def strict(a, **nil, &nil)
    a
  end

  def reject_yield(a, &nil)
    yield a
  end

  def nested_reject(a, &nil)
    [a].each { |x| yield x }
  end

  def yields(a)
    yield a
  end

  def trailing(a, b,)
    a
  end
end

double = ->(n, &nil) { n * 2 }
[1].each { |item, &nil| puts item }

module Loader
  autoload_relative :Parser, "parser"
  autoload :Lexer, "tools/lexer"
end

autoload_relative :Formatter, "formatter"

def inspect_tree(path, data, aad, suite)
  Dir.scan(path)
  rsa = OpenSSL::PKey::RSA.new(2048)
  rsa.encapsulate
  rsa.decapsulate(data)
  sender = OpenSSL::HPKE::Context::Sender.new(suite)
  sender.seal(aad, data)
  raise AbstractMethodError
end
