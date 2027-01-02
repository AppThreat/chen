class Mailer
  def deliver_to(address)
    address
  end
end

class Logger
  def deliver_to(address)
    nil
  end
end

MAILER = Mailer.new
CONSOLE = Object.new

def CONSOLE.show(text)
  text
end

class Importer
  def call(row)
    MAILER.deliver_to(row)
    CONSOLE.show(row)
    convert(row)
  end

  def convert(row)
  end
end

class CsvImporter < Importer
  def convert(row)
    row
  end
end

class Convert
  def convert(row)
    row
  end
end

module Summary
  def title = owner.upcase

  def lines
    [place, place, place, place, place, place(), place(), place(), place()]
  end
end

class Report
  include Summary
  attr_reader :owner, :place
end

class Parcel
  attr_reader :owner, :place
end
