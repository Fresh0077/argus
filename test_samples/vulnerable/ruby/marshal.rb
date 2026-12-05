require 'sinatra'
require 'json'

post '/state' do
  data = request.body.read
  state = Marshal.load(data)
  JSON.generate(state)
end
