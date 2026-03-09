#!/usr/bin/env ruby

require 'sqlite3'
require 'json'
require 'time'
require 'fileutils'
require 'optparse'

class LogForensics
  attr_reader :db, :events, :anomalies

  def initialize(db_path = 'forensics.db')
    @db_path = db_path
    @events = []
    @anomalies = []
    @init_db
  end

  private def _init_db
    @db = SQLite3::Database.new @db_path
    @db.results_as_hash = true

    @db.execute <<-SQL
      CREATE TABLE IF NOT EXISTS log_events (
        id INTEGER PRIMARY KEY,
        source_file TEXT,
        timestamp TEXT,
        level TEXT,
        message TEXT,
        raw_line TEXT,
        parsed_data TEXT,
        UNIQUE(source_file, timestamp, message)
      )
    SQL

    @db.execute <<-SQL
      CREATE TABLE IF NOT EXISTS anomalies (
        id INTEGER PRIMARY KEY,
        event_id INTEGER,
        anomaly_type TEXT,
        severity TEXT,
        description TEXT,
        score REAL,
        timestamp TEXT,
        FOREIGN KEY(event_id) REFERENCES log_events(id)
      )
    SQL

    @db.execute <<-SQL
      CREATE TABLE IF NOT EXISTS timeline (
        id INTEGER PRIMARY KEY,
        event_id INTEGER,
        timestamp TEXT,
        event_type TEXT,
        details TEXT,
        FOREIGN KEY(event_id) REFERENCES log_events(id)
      )
    SQL
  end

  def parse_syslog(file_path)
    return unless File.exist?(file_path)

    File.readlines(file_path).each do |line|
      line = line.chomp
      next if line.empty?

      if match = line.match(/^(\w+\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+)\[?(\d+)?\]?\s*:\s*(.*)$/)
        timestamp = parse_syslog_timestamp(match[1])
        host = match[2]
        process = match[3]
        pid = match[4]
        message = match[5]

        store_event(
          file_path,
          timestamp,
          'INFO',
          message,
          line,
          { host: host, process: process, pid: pid }
        )
      end
    end
  end

  def parse_apache_access_log(file_path)
    return unless File.exist?(file_path)

    File.readlines(file_path).each do |line|
      line = line.chomp
      next if line.empty?

      if match = line.match(/^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+)/)
        ip = match[1]
        timestamp = match[4]
        request = match[5]
        status = match[6].to_i
        bytes = match[7].to_i

        level = status >= 400 ? 'WARN' : 'INFO'
        message = "#{request} -> #{status}"

        store_event(
          file_path,
          timestamp,
          level,
          message,
          line,
          { ip: ip, status: status, bytes: bytes, request: request }
        )
      end
    end
  end

  def parse_apache_error_log(file_path)
    return unless File.exist?(file_path)

    File.readlines(file_path).each do |line|
      line = line.chomp
      next if line.empty?

      if match = line.match(/^\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\[.*?\])?\s*(.*)$/)
        timestamp = match[1]
        level = match[2].upcase
        message = match[4]

        store_event(
          file_path,
          timestamp,
          level,
          message,
          line,
          {}
        )
      end
    end
  end

  def parse_nginx_access_log(file_path)
    return unless File.exist?(file_path)

    File.readlines(file_path).each do |line|
      line = line.chomp
      next if line.empty?

      if match = line.match(/^(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+)/)
        ip = match[1]
        timestamp = match[2]
        request = match[3]
        status = match[4].to_i
        bytes = match[5].to_i

        level = status >= 400 ? 'WARN' : 'INFO'
        message = "#{request} -> #{status}"

        store_event(
          file_path,
          timestamp,
          level,
          message,
          line,
          { ip: ip, status: status, bytes: bytes, request: request }
        )
      end
    end
  end

  def detect_anomalies
    @db.execute('SELECT id, message, parsed_data FROM log_events').each do |row|
      event_id = row['id']
      message = row['message']
      parsed = JSON.parse(row['parsed_data'] || '{}') rescue {}

      check_error_spikes(event_id, message)
      check_suspicious_ips(event_id, parsed)
      check_failed_auth(event_id, message)
      check_privilege_escalation(event_id, message)
    end
  end

  private def check_error_spikes(event_id, message)
    if message.match?(/error|failed|denied/i)
      score = message.downcase.count('error') * 0.5
      add_anomaly(event_id, 'ERROR_SPIKE', 'MEDIUM', 'High error rate detected', score)
    end
  end

  private def check_suspicious_ips(event_id, parsed)
    ip = parsed['ip']
    return unless ip

    if ip.start_with?('127.') || ip.start_with?('192.168.')
      return
    end

    if ip.match?(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/)
      add_anomaly(event_id, 'EXTERNAL_IP', 'LOW', "Access from external IP: #{ip}", 2.5)
    end
  end

  private def check_failed_auth(event_id, message)
    if message.match?(/invalid|unauthorized|401|403/i)
      add_anomaly(event_id, 'AUTH_FAILURE', 'MEDIUM', 'Authentication failure detected', 4.0)
    end
  end

  private def check_privilege_escalation(event_id, message)
    if message.match?(/sudo|su\s|root access|privilege/i)
      add_anomaly(event_id, 'PRIV_ESCALATION', 'HIGH', 'Possible privilege escalation attempt', 7.5)
    end
  end

  private def add_anomaly(event_id, type, severity, description, score)
    @db.execute(
      'INSERT INTO anomalies (event_id, anomaly_type, severity, description, score, timestamp) VALUES (?, ?, ?, ?, ?, ?)',
      [event_id, type, severity, description, score, Time.now.iso8601]
    )
    @anomalies << { event_id: event_id, type: type, severity: severity, score: score }
  end

  private def store_event(source, timestamp, level, message, raw_line, parsed_data)
    begin
      @db.execute(
        'INSERT OR IGNORE INTO log_events (source_file, timestamp, level, message, raw_line, parsed_data) VALUES (?, ?, ?, ?, ?, ?)',
        [source, timestamp, level, message, raw_line, parsed_data.to_json]
      )
    rescue SQLite3::Exception
    end
  end

  private def parse_syslog_timestamp(ts_str)
    begin
      Time.parse(ts_str).iso8601
    rescue
      Time.now.iso8601
    end
  end

  def generate_report
    total_events = @db.execute('SELECT COUNT(*) FROM log_events').first[0]
    error_count = @db.execute('SELECT COUNT(*) FROM log_events WHERE level LIKE ? OR level LIKE ?', ['ERROR', 'WARN']).first[0]
    anomaly_count = @db.execute('SELECT COUNT(*) FROM anomalies').first[0]

    puts "\n========== FORENSICS REPORT =========="
    puts "Total Events: #{total_events}"
    puts "Errors/Warnings: #{error_count}"
    puts "Anomalies Detected: #{anomaly_count}"
    puts "\nTop Anomalies:"

    @db.execute('SELECT anomaly_type, severity, COUNT(*) as cnt FROM anomalies GROUP BY anomaly_type ORDER BY cnt DESC LIMIT 5').each do |row|
      puts "  - #{row['anomaly_type']} (#{row['severity']}): #{row['cnt']} occurrences"
    end
  end

  def export_json(output_file)
    data = {
      export_date: Time.now.iso8601,
      events: @db.execute('SELECT * FROM log_events').map(&:to_h),
      anomalies: @db.execute('SELECT * FROM anomalies').map(&:to_h)
    }

    File.write(output_file, JSON.pretty_generate(data))
  end

  def close
    @db.close if @db
  end
end

if __FILE__ == $0
  options = {}

  OptionParser.new do |opts|
    opts.banner = "Usage: log_forensics.rb [options]"

    opts.on("-s", "--syslog FILE", "Parse syslog file") do |f|
      options[:syslog] = f
    end

    opts.on("-a", "--apache FILE", "Parse Apache access log") do |f|
      options[:apache] = f
    end

    opts.on("-e", "--error FILE", "Parse Apache error log") do |f|
      options[:error] = f
    end

    opts.on("-n", "--nginx FILE", "Parse nginx access log") do |f|
      options[:nginx] = f
    end

    opts.on("-d", "--db FILE", "Database file") do |f|
      options[:db] = f
    end

    opts.on("-o", "--output FILE", "Export to JSON") do |f|
      options[:output] = f
    end
  end.parse!

  forensics = LogForensics.new(options[:db] || 'forensics.db')

  forensics.parse_syslog(options[:syslog]) if options[:syslog]
  forensics.parse_apache_access_log(options[:apache]) if options[:apache]
  forensics.parse_apache_error_log(options[:error]) if options[:error]
  forensics.parse_nginx_access_log(options[:nginx]) if options[:nginx]

  forensics.detect_anomalies
  forensics.generate_report

  forensics.export_json(options[:output]) if options[:output]
  forensics.close
end
