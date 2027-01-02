package io.appthreat.jssrc2cpg.dataflow

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*

class FieldSensitivityTests extends DataFlowCodeToCpgSuite:

  /** The code of every `exec` argument that a value from the request reaches. */
  private def reached(body: String): Set[String] =
    val cpg    = code(body.stripMargin)
    def source = cpg.call.code("req\\.query\\.\\w+")
    def sink   = cpg.call.nameExact("exec").argument(1)
    sink.reachableByFlows(source).map(_.elements.last.code).toSet

  private def handler(statements: String, before: String = ""): String =
      s"""import { exec } from 'node:child_process';
         |import express from 'express';
         |import { fillIn, Filler } from 'filler';
         |const app = express();
         |$before
         |app.get('/x', (req, res) => {
         |$statements
         |});
         |""".stripMargin

  "a field of an object literal is kept apart from the other fields" in {
      reached(handler(
        """const o = { t: req.query.t, p: 'ls' };
          |exec(o.p);
          |exec(o.t);""".stripMargin
      )) shouldBe Set("o.t")
  }

  "a nested field of an object literal is kept apart from its siblings" in {
      reached(handler(
        """const o = { a: { t: req.query.t, p: 'ls' } };
          |exec(o.a.p);
          |exec(o.a.t);""".stripMargin
      )) shouldBe Set("o.a.t")
  }

  "a literal bracket key names the field that is read" in {
      reached(handler(
        """const o = { t: req.query.t, p: 'ls' };
          |exec(o['p']);
          |exec(o['t']);""".stripMargin
      )) shouldBe Set("""o["t"]""")
  }

  "an object that a resolved function filled keeps its fields apart" in {
      reached(handler(
        """const o = {};
          |fill(o, req.query.t);
          |run(o);""".stripMargin,
        before = """function fill(o, t) { o.t = t; o.p = 'ls'; }
                   |function run(o) { exec(o.p); exec('echo ' + o.t); }""".stripMargin
      )) shouldBe Set("'echo ' + o.t")
  }

  "a constructed object keeps its fields apart" in {
      reached(handler(
        """const j = new Job(req.query.t);
          |exec(j.p);
          |exec(j.t);""".stripMargin,
        before = "class Job { constructor(t) { this.t = t; this.p = 'ls'; } }"
      )) shouldBe Set("j.t")
  }

  "an object whose name begins with a dollar sign keeps its fields apart" in {
      reached(handler(
        """const $scope = { t: req.query.t, p: 'ls' };
          |const scope = { t: 'ls', p: 'ls' };
          |show($scope);
          |exec($scope.p);
          |exec($scope.t);
          |exec(scope.t);""".stripMargin,
        before = "function show($o) { console.log($o.t); }"
      )) shouldBe Set("$scope.t")
  }

  "a destructured argument keeps its fields apart" in {
      reached(handler(
        "run({ t: req.query.t, p: 'ls' });",
        before = "function run({ t, p }) { exec(p); exec(t); }"
      )) shouldBe Set("t")
  }

  "a field built from another one" should {

      def built(statements: String, before: String = ""): Set[String] =
          reached(handler(
            s"""const o = { t: req.query.t };
             |$statements
             |exec(o.p);""".stripMargin,
            before
          ))

      "be reached after a literal bracket write" in {
          built("o['p'] = 'echo ' + o.t;") shouldBe Set("o.p")
      }

      "be reached after a computed bracket write" in {
          built("const k = 'p'; o[k] = 'echo ' + o.t;") shouldBe Set("o.p")
      }

      "be reached after a write through a second name" in {
          built("const x = o; x.p = 'echo ' + x.t;") shouldBe Set("o.p")
      }

      "be reached after a write through the first name of a second name" in {
          reached(handler(
            """const x = { t: req.query.t };
            |const o = x;
            |x.p = 'echo ' + x.t;
            |exec(o.p);""".stripMargin
          )) shouldBe Set("o.p")
      }

      "be reached after a write in a closure" in {
          built("const build = () => { o.p = 'echo ' + o.t; }; build();") shouldBe Set("o.p")
      }

      "be reached after a resolved function wrote it" in {
          built("fillLocal(o);", "function fillLocal(o) { o.p = 'echo ' + o.t; }") shouldBe
              Set("o.p")
      }

      "be reached after a resolved function passed it on to one that wrote it" in {
          built(
            "outer(o);",
            """function inner(a) { a.p = 'echo ' + a.t; }
            |function outer(b) { inner(b); }""".stripMargin
          ) shouldBe Set("o.p")
      }

      "be reached after a resolved function wrote it with brackets" in {
          built("fillLocal(o);", "function fillLocal(o) { o['p'] = 'echo ' + o.t; }") shouldBe
              Set("o.p")
      }

      "be reached after a function of a package got the object" in {
          built("fillIn(o);") shouldBe Set("o.p")
      }

      "be reached after a constructor of a package got the object" in {
          built("new Filler(o);") shouldBe Set("o.p")
      }

      "be reached after a static method got the object" in {
          built(
            "Tools.build(o);",
            "class Tools { static build(a) { a.p = 'echo ' + a.t; } }"
          ) shouldBe
              Set("o.p")
      }

      "be reached after a method of another object got the object" in {
          built(
            "helpers.build(o);",
            "const helpers = { build: (a) => { a.p = 'echo ' + a.t; } };"
          ) shouldBe Set("o.p")
      }

      "be reached after a loop variable wrote it" in {
          built("for (const e of [o]) { e.p = 'echo ' + e.t; }") shouldBe Set("o.p")
      }

      "be reached after Object.assign" in {
          built("Object.assign(o, { p: o.t });") shouldBe Set("o.p")
      }

      "be reached after a method of the object wrote it" in {
          reached(handler(
            """const j = new Job(req.query.t);
            |j.prepare();
            |exec(j.p);""".stripMargin,
            before = """class Job {
                     |  constructor(t) { this.t = t; }
                     |  prepare() { this.p = 'echo ' + this.t; }
                     |}""".stripMargin
          )) shouldBe Set("j.p")
      }
  }

  "a field that a function of a package fills through its first argument is reached" in {
      reached(handler(
        """const o = { opts: {}, t: req.query.t };
          |fillIn(o.opts, o.t);
          |exec(o.opts.p);""".stripMargin
      )) shouldBe Set("o.opts.p")
  }

  "a field written further down than the walk follows is reached" in {
      reached(handler(
        """const o = { t: req.query.t };
          |first(o);
          |exec(o.p);""".stripMargin,
        before = """function third(c) { c.p = 'echo ' + c.t; }
                   |function second(b) { third(b); }
                   |function first(a) { second(a); }""".stripMargin
      )) shouldBe Set("o.p")
  }

  "a long chain of members read in a loop ends" in {
      reached(handler(
        """let n = { v: req.query.v };
          |while (n.next) { n = n.next.next.prev; n.a.b.c.d.e = n.v; }
          |exec(n.a.b.c.d.e);""".stripMargin
      )) shouldBe Set("n.a.b.c.d.e")
  }

  "a list that is filled from another field is reached" in {
      reached(handler(
        """const o = { args: [], t: req.query.t };
          |o.args.push(o.t);
          |exec(o.args.join(' '));""".stripMargin
      )) shouldBe Set("o.args.join(' ')")
  }

  "a list that is filled from another field through a second name is reached" in {
      reached(handler(
        """const o = { args: [], t: req.query.t };
          |const list = o.args;
          |list.push(o.t);
          |exec(o.args.join(' '));""".stripMargin
      )) shouldBe Set("o.args.join(' ')")
  }

  "a nested field that is built through a second name of its object is reached" in {
      reached(handler(
        """const o = { a: { t: req.query.t } };
          |const inner = o.a;
          |inner.p = 'echo ' + inner.t;
          |exec(o.a.p);""".stripMargin
      )) shouldBe Set("o.a.p")
  }

  "a nested field that is built from a sibling is reached" in {
      reached(handler(
        """const o = { a: { t: req.query.t } };
          |o.a.p = 'echo ' + o.a.t;
          |exec(o.a.p);""".stripMargin
      )) shouldBe Set("o.a.p")
  }

  "a list that a push of a field fills is reached" in {
      reached(handler(
        """const options = { args: [], title: req.query.title };
          |options.args.push(options.title);
          |exec(options.args.join(' '));""".stripMargin
      )) shouldBe Set("options.args.join(' ')")
  }

  "an object whose methods call each other is analysed once per method" in {
      reached(handler(
        """const j = new Job(req.query.t);
          |j.a();
          |exec(j.p);
          |exec(j.t);""".stripMargin,
        before = """class Job {
                   |  constructor(t) { this.t = t; this.p = 'ls'; }
                   |  a() { this.b(); this.c(); }
                   |  b() { this.a(); this.c(); }
                   |  c() { this.a(); this.b(); }
                   |}""".stripMargin
      )) shouldBe Set("j.t")
  }

  "a field that a function passes to itself is open" in {
      reached(handler(
        """const tree = { t: req.query.t, left: { left: { left: {} } } };
          |fill(tree, tree.t);
          |exec(tree.left.left.left.p);""".stripMargin,
        before = """function fill(node, t) {
                   |  if (!node.left) return;
                   |  node.left.p = t;
                   |  fill(node.left, t);
                   |}""".stripMargin
      )) shouldBe Set("tree.left.left.left.p")
  }

  "a write through an alias opens the field also below the calls that are followed" in {
      reached(handler(
        """const tree = { t: req.query.t, left: { left: { left: {} } } };
          |copyDown(tree, tree.t);
          |exec(tree.left.left.left.p);""".stripMargin,
        before = """function put(node, t) { node.p = t; }
                   |function copyDown(node, t) {
                   |  if (!node) return;
                   |  const left = node.left;
                   |  put(left, t);
                   |  copyDown(left, t);
                   |}""".stripMargin
      )) shouldBe Set("tree.left.left.left.p")
  }

  "a function that calls itself with two fields of an object is analysed once" in {
      reached(handler(
        """const tree = { t: req.query.t, p: 'ls', left: null, right: null };
          |depth(tree);
          |exec(tree.p);
          |exec(tree.t);""".stripMargin,
        before = """function depth(node) {
                   |  if (!node) return 0;
                   |  return 1 + Math.max(depth(node.left), depth(node.right));
                   |}""".stripMargin
      )) shouldBe Set("tree.t")
  }

  /** `f` hands an object to `g` and then a field of it, and `g` hands the object back. */
  private def handBack(inF: String, inG: String): String =
      s"""function f(node, t, n) {
         |  if (n > 0) { g(node, t, n - 1); g(node.left, t, n - 1); $inF }
         |}
         |function g(node, t, n) {
         |  if (n > 0) { f(node, t, n - 1); $inG }
         |}""".stripMargin

  private val nested = "{ left: { left: { left: { p: 'ls' }, p: 'ls' } } }"

  "a field is open when two functions pass on an object and then a field of it" in {
      val write = "node.left.p = t;"
      List(handBack(inF = "", inG = write), handBack(inF = write, inG = "")).foreach {
          functions =>
              reached(handler(
                s"""const tree = { t: req.query.t, p: 'ls', left: $nested };
                   |f(tree.left.left, tree.t, 5);
                   |exec(tree.left.left.left.p);
                   |exec(tree.p);""".stripMargin,
                before = functions
              )) shouldBe Set("tree.left.left.left.p")
      }
  }

  "two functions that pass on an object and then a field of it leave other objects apart" in {
      reached(handler(
        s"""const tree = { t: req.query.t, p: 'ls', left: $nested };
           |const other = { p: 'ls', left: $nested };
           |f(other.left.left, other.p, 5);
           |exec(other.left.left.left.p);
           |exec(other.p);
           |exec(tree.left.left.left.p);
           |exec(tree.p);""".stripMargin,
        before = handBack(inF = "", inG = "node.left.p = t;")
      )) shouldBe Set.empty
  }

  "a field stays closed when an object and then a field of it are passed on to be read" in {
      reached(handler(
        s"""const tree = { t: req.query.t, p: 'ls', left: $nested };
           |f(tree.left.left, tree.t);
           |exec(tree.left.left.left.p);
           |exec(tree.p);""".stripMargin,
        before = """function f(node, t) { g(node, t); g(node.left, t); }
                   |function g(node, t) { console.log(node.p); }""".stripMargin
      )) shouldBe Set.empty
  }

  "a copy of an object keeps the tainted field" in {
      reached(handler(
        """const o = { t: req.query.t, p: 'ls' };
          |const c = { ...o };
          |exec(c.t);""".stripMargin
      )) shouldBe Set("c.t")
  }

  "a computed key reads any field" in {
      reached(handler(
        """const o = { t: req.query.t, p: 'ls' };
          |exec(o[req.query.k]);""".stripMargin
      )) shouldBe Set("o[req.query.k]")
  }

  "an accessor that builds from another field is reached" in {
      reached(handler(
        """const j = new Job(req.query.t);
          |exec(j.full);""".stripMargin,
        before = """class Job {
                   |  constructor(t) { this.t = t; }
                   |  get full() { return 'x ' + this.t; }
                   |}""".stripMargin
      )) shouldBe Set("j.full")
  }

  "a field keeps apart when a string only looks like an accessor" in {
      reached(handler(
        """const o = { t: req.query.t, p: 'ls' };
          |exec(o.p);""".stripMargin,
        before = "function p() { return 'get p() {'; }"
      )) shouldBe Set.empty[String]
  }

  "a field of each element of a list reaches the method it is passed to" in {
      reached(handler(
        """const nav = new Navbar();
          |nav.render(req.query.languages);""".stripMargin,
        before = """class Navbar {
                   |  changeLanguage(langKey) { exec(langKey); }
                   |  render(res) {
                   |    this.languages = res;
                   |    for (const language of this.languages) this.changeLanguage(language.key);
                   |  }
                   |}""".stripMargin
      )) shouldBe Set("langKey")
  }

  "a nested object is followed like the object itself" should {

      def built(statements: String, before: String = ""): Set[String] =
          reached(handler(
            s"""const o = { a: { t: req.query.t } };
             |$statements
             |exec(o.a.p);""".stripMargin,
            before
          ))

      "be reached after a function of a package got it" in {
          built("fillIn(o.a);") shouldBe Set("o.a.p")
      }

      "be reached after a write in a closure" in {
          built("const build = () => { o.a.p = 'echo ' + o.a.t; }; build();") shouldBe Set("o.a.p")
      }

      "be reached after a resolved function wrote it" in {
          built("fillLocal(o.a);", "function fillLocal(a) { a.p = 'echo ' + a.t; }") shouldBe
              Set("o.a.p")
      }
  }

  "an object with a function that captured a value" should {

      def fromCookie(body: String): Set[String] =
        val cpg    = code(body.stripMargin)
        def source = cpg.method.name("handle").parameter.name("cookie")
        def sink   = cpg.call.nameExact("exec").argument(1)
        sink.reachableByFlows(source).map(_.elements.last.code).toSet

      "give it out whichever field is read" in {
          fromCookie("""
            |function handle(cookie) {
            |  const o = { key: 'k', run: () => send(cookie) };
            |  exec(o.key);
            |}""") shouldBe Set("o.key")
      }

      "keep its fields apart without such a function" in {
          fromCookie("""
            |function handle(cookie) {
            |  const o = { key: 'k', c: cookie, run: () => send('fixed') };
            |  exec(o.key);
            |}""") shouldBe Set.empty[String]
      }

      val get = """import api from 'client';
                  |const get = ({ id, cookie }) => { send(cookie); return api.get(`/d/${id}`); };
                  |""".stripMargin

      "give out what it put into another object" in {
          fromCookie(get + """
            |const options = (id, cookie) => { return wrap({ key: [id], fn: () => get({ id, cookie }) }); };
            |function handle(cookie) { exec(options('1', cookie)); }
            |""") shouldBe Set("options('1', cookie)")
      }

      "keep apart the fields of an object that no held function builds" in {
          fromCookie("""
            |const get = ({ id, cookie }) => { return id; };
            |function handle(cookie) { exec(get({ id: '1', cookie })); }
            |""") shouldBe Set.empty[String]
      }

      val create = """import { useMutation } from 'query';
                     |const create = ({ config, id }) => {
                     |  const { done, ...rest } = config || {};
                     |""".stripMargin

      "give out a field of the object it was read from" in {
          fromCookie(create + """
            |  return useMutation({ onSuccess: () => { refresh(id); }, ...rest });
            |};
            |function handle(cookie) { exec(create({ id: cookie })); }
            |""") shouldBe Set("create({ id: cookie })")
      }

      "keep that field apart when no function captured it" in {
          fromCookie(create + """
            |  return useMutation({ onSuccess: () => { refresh('all'); }, ...rest });
            |};
            |function handle(cookie) { exec(create({ id: cookie })); }
            |""") shouldBe Set.empty[String]
      }
  }

end FieldSensitivityTests
