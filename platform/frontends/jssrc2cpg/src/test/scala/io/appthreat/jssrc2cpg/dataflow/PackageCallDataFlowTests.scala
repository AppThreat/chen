package io.appthreat.jssrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.dataflowengineoss.passes.reachingdef.{
    ReachingDefProblem,
    ReachingDefTransferFunction
}
import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.CfgNode
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.{ICallResolver, NoResolve}

/** A call of a package's function does not change the package, and a call does not change the
  * result of another call that is written once as its argument.
  */
class PackageCallDataFlowTests extends DataFlowCodeToCpgSuite:

  private given ICallResolver = NoResolve

  /** The definitions that chen 4.0.21 counts for the method of the limit's test. */
  private val MainCount = 27

  /** Whether the parameter `input` reaches what is given to `sink(...)` under the given label. */
  private def reaches(cpg: Cpg, label: String): Boolean =
    def source = cpg.parameter.nameExact("input")
    cpg.call.nameExact("sink").where(_.argument(1).code(s"[\"']$label[\"']")).argument(2)
        .reachableByFlows(source).nonEmpty

  private val manifest =
      """{"name": "app", "dependencies": {"nconf": "0.12", "lodash": "4", "express": "4",
        |"store-alias": "npm:store@1", "@acme/shared": "workspace:*", "own-lib": "file:../own-lib"},
        |"peerDependencies": {"peer-lib": "1"}, "optionalDependencies": {"opt-lib": "1"}}""".stripMargin

  "a call of a package's function" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const path = require('path');
          |const _ = require('lodash');
          |const peer = require('peer-lib');
          |const opt = require('opt-lib');
          |const aliased = require('store-alias');
          |import * as nodePath from 'node:path';
          |function a(input) { sink('builtin', path.resolve('files', input)); sink('builtin-after', path.sep); }
          |function b(input) { use(_.trim(input)); sink('listed-after', _.VERSION); }
          |function c(input) { use(peer.run(input)); sink('peer-after', peer.name); }
          |function d(input) { use(opt.run(input)); sink('optional-after', opt.name); }
          |function e(input) { use(aliased.run(input)); sink('alias-after', aliased.name); }
          |function f(input) { use(nodePath.join('x', input)); sink('namespace-after', nodePath.sep); }
          |""".stripMargin,
        "a.js"
      )

      "carry its argument to its result" in {
          reaches(cpg, "builtin") shouldBe true
      }

      "leave the package as it was" in {
          Seq(
            "builtin-after",
            "listed-after",
            "peer-after",
            "optional-after",
            "alias-after",
            "namespace-after"
          ).filter(reaches(cpg, _)) shouldBe empty
      }
  }

  "a call on an object that is not a package" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const store = require('./store');
          |const shared = require('@acme/shared');
          |const lib = require('own-lib');
          |const sub = require('#store');
          |const mapped = require('@app/store');
          |const made = require('express')();
          |function a(input) { store.put(input); sink('relative', store.get()); }
          |function b(input) { shared.put(input); sink('workspace', shared.get()); }
          |function c(input) { lib.put(input); sink('file', lib.get()); }
          |function d(input) { sub.put(input); sink('subpath', sub.get()); }
          |function e(input) { mapped.put(input); sink('path-alias', mapped.get()); }
          |function f(input) { made.put(input); sink('made-by-package', made.get()); }
          |function g(input) { const list = []; list.push(input); sink('local', list.join(' ')); }
          |""".stripMargin,
        "a.js"
      )

      "change the object" in {
          Seq("relative", "workspace", "file", "subpath", "path-alias", "made-by-package", "local")
              .filterNot(reaches(cpg, _)) shouldBe empty
      }
  }

  "a package that can keep what it is given" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const queue = require('lodash');
          |const path = require('path');
          |function a(input) { queue.push(input); sink('push-pop', queue.pop()); }
          |function b(input) { use(path.join(input)); path.normalize(input); sink('builtin', path.sep); }
          |""".stripMargin,
        "a.js"
      ).moreCode(
        """
          |const cache = require('nconf');
          |function write(input) { cache.put('k', input); sink('other-names', cache.fetch('k')); }
          |""".stripMargin,
        "b.js"
      ).moreCode(
        """
          |const cache = require('nconf');
          |async function c(input) {
          |  await cache.save(input);
          |  sink('awaited', await cache.load());
          |}
          |function d(input) { cache.save(input).then(done); sink('chained', cache.load()); }
          |function e(input) { void cache.save(input); sink('member', cache.entries.first()); }
          |""".stripMargin,
        "c.js"
      ).moreCode(
        """
          |const cache = require('nconf');
          |function f(input) { cache.save(input); sink('handed-on', drain(cache)); }
          |""".stripMargin,
        "d.js"
      ).moreCode(
        """
          |const cache = require('nconf');
          |function g(input) { cache.save(input); sink('field', cache.last); }
          |""".stripMargin,
        "e.js"
      ).moreCode(
        """
          |const fs = require('fs');
          |function h(input) { fs.writeFileSync('f', input); sink('file', fs.readFileSync('f')); }
          |""".stripMargin,
        "f.js"
      ).moreCode(
        """
          |const _ = require('lodash');
          |function i(xs, input) { use(_.map(xs, input)); sink('used-result', _.VERSION); }
          |""".stripMargin,
        "g.js"
      )

      "be changed by a statement when something is taken back from it" in {
          Seq(
            "push-pop",
            "other-names",
            "awaited",
            "chained",
            "member",
            "handed-on",
            "field",
            "file"
          )
              .filterNot(reaches(cpg, _)) shouldBe empty
      }

      "stay as it was after a call whose result is used" in {
          reaches(cpg, "used-result") shouldBe false
      }

      "stay as it was when the language ships it" in {
          reaches(cpg, "builtin") shouldBe false
      }
  }

  "a call whose result is used" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const store = require('nconf');
          |function a(input) { const ok = store.set('a', input); log(ok); sink('assigned', store.get('a')); }
          |""".stripMargin,
        "a.js"
      ).moreCode(
        """
          |const store = require('nconf');
          |async function b(input) { const r = await store.set('b', input); sink('awaited', await store.get('b')); }
          |""".stripMargin,
        "b.js"
      ).moreCode(
        """
          |const store = require('nconf');
          |function c(input) { if (!store.set('c', input)) { return; } sink('tested', store.get('c')); }
          |""".stripMargin,
        "c.js"
      ).moreCode(
        """
          |const store = require('nconf');
          |function d(input, key) { use(store.put(key, input)); sink('passed', store.get(key)); }
          |""".stripMargin,
        "d.js"
      ).moreCode(
        """
          |const queue = require('lodash');
          |function e(input) { const length = queue.push(input); sink('popped', queue.pop()); }
          |""".stripMargin,
        "e.js"
      ).moreCode(
        """
          |const queue = require('lodash');
          |function f(input) { return queue.add(input); }
          |function g(input) { queue.forEach((item) => sink('returned', item)); }
          |""".stripMargin,
        "f.js"
      )

      "change the package when it is read back" in {
          Seq("assigned", "awaited", "tested", "passed", "popped")
              .filterNot(reaches(cpg, _)) shouldBe empty
      }
  }

  "a package read by a callback" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const store = require('nconf');
          |async function a(input) { await store.setItem('a', input); store.getItem('a').then((v) => sink('then', v)); }
          |""".stripMargin,
        "a.js"
      ).moreCode(
        """
          |const store = require('nconf');
          |function b(input) { store.set('b', input); store.each((v, k) => { sink('each', v); }); }
          |""".stripMargin,
        "b.js"
      ).moreCode(
        """
          |const queue = require('lodash');
          |function c(input) { queue.add(input); queue.process((job) => { sink('process', job); }); }
          |""".stripMargin,
        "c.js"
      ).moreCode(
        """
          |const queue = require('lodash');
          |function handle(data) { sink('handler', data); }
          |function d(input) { queue.emit('data', input); queue.on('data', handle); }
          |""".stripMargin,
        "d.js"
      ).moreCode(
        """
          |const queue = require('lodash');
          |async function e(input) { queue.push(input); for await (const x of queue.consume()) sink('for-await', x); }
          |""".stripMargin,
        "e.js"
      ).moreCode(
        """
          |const queue = require('lodash');
          |function f(input) { queue.push(input); for (const x of queue) sink('iterated', x); }
          |""".stripMargin,
        "f.js"
      )

      "give what it was handed" in {
          Seq("then", "each", "process", "handler", "for-await", "iterated")
              .filterNot(reaches(cpg, _)) shouldBe empty
      }
  }

  "a pure helper of a package" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const express = require('express');
          |function a(input) { use(express.static(input)); const r = express.Router(); sink('router', r); }
          |""".stripMargin,
        "a.js"
      ).moreCode(
        """
          |const _ = require('lodash');
          |function b(input) { use(_.get(input, 'a')); sink('other-key', _.get(other, 'b')); sink('helper', _.now()); }
          |""".stripMargin,
        "b.js"
      )

      "not carry what another helper was handed" in {
          Seq("router", "other-key", "helper").filter(reaches(cpg, _)) shouldBe empty
      }
  }

  "the limit on definitions" should {
      val cpg = code(manifest, "package.json").moreCode(
        """
          |const path = require('path');
          |const _ = require('lodash');
          |function a(input, list) {
          |  const name = path.resolve('files', input);
          |  list.push(_.map(name, format(input)), path.basename(name));
          |  render(once(name), global);
          |}
          |""".stripMargin,
        "a.js"
      )

      "count the arguments that a call leaves unchanged" in {
          val transfer = ReachingDefProblem.create(cpg.method.nameExact("a").head)
              .transferFunction.asInstanceOf[ReachingDefTransferFunction]
          // the sum that atom compares with `--max-num-def`
          transfer.gen.values.map(_.size).sum shouldBe MainCount
          transfer.gen.collect { case (_: CfgNode, definitions) => definitions.size }.sum should
              be < MainCount
      }
  }

  "a bare module name under a baseUrl" should {
      val cpg = code(manifest, "package.json")
          .moreCode("""{"compilerOptions": {"baseUrl": "./src"}}""", "tsconfig.json")
          .moreCode("export const put = (x) => x;", "src/events.js")
          .moreCode(
            """
              |import * as events from 'events';
              |import * as util from 'util';
              |export function a(input) { events.put(input); sink('own-file', events.get()); }
              |export function b(input) { use(util.put(input)); sink('builtin', util.inspect); }
              |""".stripMargin,
            "src/a.js"
          )

      "name the project's file when it has one of that name" in {
          reaches(cpg, "own-file") shouldBe true
          reaches(cpg, "builtin") shouldBe false
      }
  }

  "a package.json that is not JSON" should {
      val cpg = code("{ not json", "package.json").moreCode(
        """
          |const util = require('util');
          |const nconf = require('nconf');
          |function a(input) { use(util.format(input)); sink('builtin', util.inspect); }
          |function b(input) { nconf.put(input); sink('unlisted', nconf.all()); }
          |""".stripMargin,
        "a.js"
      )

      "leave built-ins as packages and keep the flow of everything else" in {
          reaches(cpg, "builtin") shouldBe false
          reaches(cpg, "unlisted") shouldBe true
      }
  }

  "the result of a call written as an argument" should {
      val cpg = code("""
          |function a(input) { of().pipe(map(input), catchError(handler)); }
          |function b(input) { fill(buffer(), input); sink(buffer()); }
          |""".stripMargin)

      /** What the reaching definitions say the calls with this code take their values from. */
      def definedBy(written: String) =
          cpg.call.filter(_.code == written).ddgIn.code.l

      "not take the other arguments when the method writes it once" in {
          definedBy("catchError(handler)") should not contain "map(input)"
      }

      "take them when the method writes it again" in {
          definedBy("buffer()") should contain("input")
      }
  }
end PackageCallDataFlowTests
