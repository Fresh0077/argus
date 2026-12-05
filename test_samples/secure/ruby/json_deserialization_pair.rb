require 'sinatra'
require 'json'

post '/state' do
  data = request.body.read
  state = JSON.parse(data)
  JSON.generate(state)
end
