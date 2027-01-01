$total ||= 1
$first, $second = 1, 2
encoding = __ENCODING__

class Report
  memoize def self.latest(name)
    name
  end
end

def ($total).described
  "total"
end

case encoding
in { "name": }
  name
end
