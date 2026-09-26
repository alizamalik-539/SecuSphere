require "json"
require "open3"
require "timeout"
require "webrick"

PORT = 8787
TARGET = "http://wordpress"
SCAN_TIMEOUT = 120

def json_response(response, status, payload)
  response.status = status
  response["Content-Type"] = "application/json"
  response.body = JSON.generate(payload)
end

server = WEBrick::HTTPServer.new(
  Port: PORT,
  BindAddress: "0.0.0.0",
  AccessLog: [],
  Logger: WEBrick::Log.new($stderr, WEBrick::Log::WARN)
)

server.mount_proc "/health" do |_request, response|
  json_response(
    response,
    200,
    {
      status: "ok",
      service: "wpscan-worker",
      target: TARGET
    }
  )
end

server.mount_proc "/scan" do |request, response|
  unless request.request_method == "POST"
    json_response(response, 405, { error: "POST required" })
    next
  end

  command = [
    "/usr/local/bundle/bin/wpscan",
    "--url", TARGET,
    "--format", "json",
    "--no-update"
  ]

  begin
    stdout = nil
    stderr = nil
    process_status = nil

    Timeout.timeout(SCAN_TIMEOUT) do
      stdout, stderr, process_status = Open3.capture3(*command)
    end

    unless process_status.success?
      json_response(
        response,
        502,
        {
          error: "WPScan execution failed",
          details: stderr.to_s.strip.empty? ? stdout.to_s.strip : stderr.to_s.strip
        }
      )
      next
    end

    parsed = JSON.parse(stdout)

    json_response(
      response,
      200,
      {
        status: "completed",
        result: parsed
      }
    )
  rescue Timeout::Error
    json_response(
      response,
      504,
      { error: "WPScan scan timed out" }
    )
  rescue JSON::ParserError
    json_response(
      response,
      502,
      { error: "WPScan returned invalid JSON" }
    )
  rescue StandardError => e
    json_response(
      response,
      500,
      {
        error: "WPScan worker error",
        details: e.message
      }
    )
  end
end

trap("INT") { server.shutdown }
trap("TERM") { server.shutdown }

server.start
