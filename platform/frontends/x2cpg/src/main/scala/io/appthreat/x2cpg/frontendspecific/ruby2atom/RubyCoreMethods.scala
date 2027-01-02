package io.appthreat.x2cpg.frontendspecific.ruby2atom

/** Names of methods that Ruby's own classes, or those every Rails object has, answer to. A call of
  * such a name on an object of an unknown class says nothing about which class it is.
  */
object RubyCoreMethods:

  private val ofObject =
      """new allocate initialize class clone dup freeze frozen hash inspect itself method methods nil
        |object_id send public_send singleton_class tap then to_s to_str to_sym to_a to_ary to_h
        |to_hash to_i to_int to_f to_r to_c to_proc to_json as_json to_param to_query to_xml to_yaml
        |display extend yield_self name call arity curry bind unbind owner source parameters
        |instance_variables instance_of is_a kind_of respond_to presence try in_time_zone""".stripMargin

  private val ofCollections =
      """all any append assoc at bsearch chunk chunk_while clear collect collect_concat combination
        |compact compact_blank compare_by_identity concat count cycle default delete delete_at
        |delete_if detect difference dig drop drop_while each each_cons each_entry each_index
        |each_key each_pair each_slice each_value each_with_index each_with_object empty entries
        |except excluding fetch fetch_values fill filter filter_map find find_all find_index first
        |flat_map flatten grep grep_v group_by has_key has_value include index index_by inject insert
        |intersect intersection invert join keep_if key keys lazy last length map max max_by member
        |merge min min_by minmax none one pack partition permutation pluck pop prepend product push
        |reduce rehash reject replace reverse reverse_each rewind rindex rotate sample select shift
        |shuffle size slice slice_when sort sort_by split stringify_keys sum symbolize_keys store
        |take take_while tally times transform_keys transform_values transpose union uniq unshift
        |update values values_at with_index with_object zip next peek step upto downto""".stripMargin

  private val ofText =
      """b bytes byteslice bytesize capitalize casecmp center chars chomp chop chr codepoints crypt
        |delete_prefix delete_suffix downcase dump each_byte each_char each_line encode encoding
        |end_with force_encoding gsub hex intern lines ljust lstrip match matches next oct ord
        |partition rjust rpartition rstrip scan scrub squeeze squish start_with strip sub succ swapcase
        |tr tr_s truncate unpack unpack1 upcase unicode_normalize camelize classify constantize
        |dasherize demodulize humanize parameterize pluralize singularize tableize titleize
        |underscore html_safe captures named_captures begin end offset pre_match post_match
        |escape unescape compile quote format printf""".stripMargin

  private val ofFilesAndTime =
      """abs ceil floor round truncate divmod zero positive negative even odd succ pred
        |basename dirname extname expand_path path exist exists file directory open close closed read
        |write puts print putc gets getc readline readlines readchar binread binwrite flush sync seek
        |tell pos eof fileno stat mkpath rmtree unlink rename chmod chown glob children
        |now today year month day hour min sec usec utc localtime strftime iso8601 parse ago since
        |from_now advance change run start stop wait value kill alive wakeup exit status success
        |pid body code message headers response request exception backtrace full_message cause""".stripMargin

  private val ofRecords =
      """all find find_by where not order limit offset joins includes preload eager_load references
        |having group select distinct unscoped scoped rewhere reorder none first last take build
        |create save update update_all update_attribute update_attributes update_column
        |update_columns destroy destroy_all delete_all insert_all upsert_all assign_attributes
        |attributes attribute_names reload touch toggle increment decrement valid invalid validate
        |errors new_record persisted changed changes id ids exists count_by_sql connection execute
        |transaction lock table_name columns column_names record_timestamps add full_messages
        |params session cookies flash env logger controller action_name controller_name render
        |redirect_to head respond_to format html json xml js text permit require permitted to_unsafe_h
        |deliver deliver_now deliver_later perform perform_now perform_later perform_async perform_in
        |config configure application root options get post put patch delete head set url host port
        |query scheme user password email title description content type kind data item items result
        |results key value label state""".stripMargin

  private def namesIn(lists: String*): Set[String] = lists.flatMap(_.split("\\s+")).toSet

  private val names: Set[String] =
      namesIn(ofObject, ofCollections, ofText, ofFilesAndTime, ofRecords)

  /** Names of methods of Ruby's reflection, and of some that take an argument. Written without one
    * on any other object they are attributes, as in `user.name`.
    */
  private val ofAttributes =
      "name owner source parameters display method center offset format index member match b"

  private val ofValues = namesIn(ofObject, ofCollections, ofText) -- namesIn(ofAttributes)

  /** Whether the methods of this name make a new object of a text, list or any other object, rather
    * than being the name of an attribute as well, like `host`.
    */
  def givesNewValue(name: String): Boolean = ofValues.contains(name.stripSuffix("?"))

  def contains(name: String): Boolean =
      names.contains(name.stripSuffix("?").stripSuffix("!").stripSuffix("="))
end RubyCoreMethods
